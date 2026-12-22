#include "core/she_server.h"
#include "core/she_config.h"
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SHE_MAX_WORKER_RESPAWNS 16

static volatile sig_atomic_t g_shutdown = 0;
static volatile sig_atomic_t g_reload = 0;

static void sig_handler(int sig) {
    if (sig == SIGHUP) {
        g_reload = 1;
        return;
    }
    g_shutdown = 1;
    if (g_she_server) {
        g_she_server->is_running = 0;
    }
}

static void print_usage(const char *prog) {
    printf("Usage: %s [options]\n", prog);
    printf("Options:\n");
    printf("  -c <conf>         Configuration file path (e.g. she.conf)\n");
    printf("  -p <port>         Listen port (default: 8899)\n");
    printf("  -S <tls_port>     Dedicated HTTPS TLS listener port (requires ssl.cert & ssl.key)\n");
    printf("  -b <ip>           Bind IP address (default: 0.0.0.0)\n");
    printf("  -d <dir>          Document root directory (default: ./www)\n");
    printf("  -w <workers>      Worker process count with SO_REUSEPORT (default: 1, max: %d)\n", SHE_MAX_WORKERS);
    printf("  -k <seconds>      Keep-alive timeout in seconds (default: 15)\n");
    printf("  -r <seconds>      Header/request read timeout in seconds (default: 10)\n");
    printf("  -m <connections>  Max simultaneous connections (default: 1024)\n");
    printf("  -v                Verbose mode\n");
    printf("  -h                Show this help message\n");
}

static int run_worker_instance(const she_server_config_t *config, int worker_idx) {
    g_she_worker_slot = (worker_idx >= 0 && worker_idx < SHE_MAX_WORKERS) ? worker_idx : 0;
    she_server_t *srv = she_server_init(config);
    if (!srv) {
        fprintf(stderr, "Failed to initialize SHE server%s\n",
                worker_idx >= 0 ? " worker" : "");
        return 1;
    }

    if (she_server_start(srv) != 0) {
        she_server_free(srv);
        return 1;
    }

    if (g_she_shared_stats && worker_idx >= 0 && worker_idx < SHE_MAX_WORKERS) {
        atomic_store_explicit(&g_she_shared_stats->worker_ready[worker_idx], 1U, memory_order_release);
    }

    if (worker_idx < 0) {
        printf("[READY] SHE server started successfully. Press Ctrl+C to terminate.\n");
    } else {
        printf("[WORKER #%d pid=%d] SO_REUSEPORT listener ready.\n", worker_idx + 1, (int)getpid());
    }
    fflush(stdout);

    while (!g_shutdown && srv->is_running) {
        if (g_reload) {
            g_reload = 0;
            she_server_hot_reload_config(srv, srv->config.config_file);
            printf("[RELOAD] Zero-downtime SIGHUP config reload completed (#%llu)\n",
                   (unsigned long long)srv->stats.config_reloads);
            fflush(stdout);
        }
        she_server_step(srv, 100);
    }

    if (worker_idx < 0) {
        printf("\n[SHUTDOWN] Draining active connections and terminating SHE gracefully...\n");
    }
    she_server_drain_connections(srv, 250);

    if (worker_idx < 0) {
        printf(" Statistics summary:\n");
        printf("  Total Connections: %llu\n", (unsigned long long)srv->stats.total_connections);
        printf("  Total Requests:    %llu\n", (unsigned long long)srv->stats.total_requests);
        printf("  Bytes Read:        %llu\n", (unsigned long long)srv->stats.bytes_read);
        printf("  Bytes Written:     %llu\n", (unsigned long long)srv->stats.bytes_written);
        if (srv->security) {
            printf("  Rate Limit Blocks: %llu\n", (unsigned long long)srv->security->total_rate_blocks);
            printf("  Host Rejections:   %llu\n", (unsigned long long)srv->security->total_host_rejections);
        }
    } else {
        printf("[WORKER #%d pid=%d] Drained cleanly (requests=%llu, connections=%llu).\n",
               worker_idx + 1, (int)getpid(),
               (unsigned long long)srv->stats.total_requests,
               (unsigned long long)srv->stats.total_connections);
    }

    she_server_free(srv);
    if (worker_idx < 0) {
        printf("[DONE] Exited cleanly.\n");
    }
    fflush(stdout);
    return 0;
}

int main(int argc, char *argv[]) {
    she_server_config_t config;
    memset(&config, 0, sizeof(config));
    
    strcpy(config.bind_ip, "0.0.0.0");
    config.port = 8899;
    strcpy(config.document_root, "./www");
    config.max_connections = 1024;
    config.keepalive_timeout_sec = 15;
    config.read_timeout_sec = 10;
    config.max_keepalive_requests = 100;
    strcpy(config.server_tag, "SHE/1.0 (Secure HTTP Engine)");
    config.verbose = 1;
    config.workers = 1;
    
    config.security_cfg.enable_rate_limit = 1;
    config.security_cfg.rate_limit_rps = 40.0;
    config.security_cfg.rate_limit_burst = 30.0;
    config.security_cfg.enable_security_headers = 1;
    config.security_cfg.strict_host_check = 1;
    config.security_cfg.block_smuggling = 1;
    
    config.auth_enabled = 1;
    strcpy(config.auth_path, "/secure/");
    config.auth_user[0] = '\0';
    config.auth_pass[0] = '\0';
    const char *env_user = getenv("SHE_AUTH_USER");
    const char *env_pass = getenv("SHE_AUTH_PASS");
    if (env_user && *env_user) {
        snprintf(config.auth_user, sizeof(config.auth_user), "%s", env_user);
    }
    if (env_pass && *env_pass) {
        snprintf(config.auth_pass, sizeof(config.auth_pass), "%s", env_pass);
    }
    
    config.vhost_enabled = 1;
    strcpy(config.vhost_map, "docs.local:./www/docs,api.local:./www/api,secure.local:./www/secure:auth");
    
    /* Phase 4 defaults */
    config.deflate_enabled = 1;
    config.deflate_min_size = 128;
    config.rewrite_enabled = 1;
    strcpy(config.rewrite_rules, "/old-docs=>/docs/index.html");
    strcpy(config.redirect_rules, "/legacy=>301:/index.html,/guide=>302:/docs/");
    config.proxy_enabled = 1;
    strcpy(config.proxy_path, "/proxy");
    strcpy(config.proxy_backend, "127.0.0.1:3000");
    config.proxy_pool_size = 16;
    config.proxy_fail_cooldown_sec = 10;
    config.fastcgi_enabled = 1;
    strcpy(config.fastcgi_path, "/fastcgi");
    config.fastcgi_backend[0] = '\0';
    config.fastcgi_fail_cooldown_sec = 10;
    config.http2_enabled = 1;
    
    /* Pre-scan -c <conf> so explicit CLI flags always override config file values */
    const char *explicit_conf = NULL;
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "-c") == 0) {
            explicit_conf = argv[i + 1];
        }
    }
    if (explicit_conf) {
        snprintf(config.config_file, sizeof(config.config_file), "%s", explicit_conf);
        she_config_load_file(&config, explicit_conf);
    } else if (access("she.conf", R_OK) == 0) {
        snprintf(config.config_file, sizeof(config.config_file), "%s", "she.conf");
        she_config_load_file(&config, "she.conf");
    }

    int opt;
    while ((opt = getopt(argc, argv, "c:p:S:b:d:w:k:r:m:vh")) != -1) {
        switch (opt) {
            case 'c': break; /* already loaded above */
            case 'p': config.port = atoi(optarg); break;
            case 'S':
                config.ssl_tls_port = atoi(optarg);
                if (config.ssl_tls_port > 0) config.ssl_enabled = 1;
                break;
            case 'b': strncpy(config.bind_ip, optarg, sizeof(config.bind_ip) - 1); break;
            case 'd': strncpy(config.document_root, optarg, sizeof(config.document_root) - 1); break;
            case 'w': config.workers = atoi(optarg); break;
            case 'k': config.keepalive_timeout_sec = atoi(optarg); break;
            case 'r': config.read_timeout_sec = atoi(optarg); break;
            case 'm': config.max_connections = atoi(optarg); break;
            case 'v': config.verbose = 1; break;
            case 'h': print_usage(argv[0]); return 0;
            default:  print_usage(argv[0]); return 1;
        }
    }

    if (config.workers < 1) config.workers = 1;
    if (config.workers > SHE_MAX_WORKERS) config.workers = SHE_MAX_WORKERS;
    
    /* Setup signal handlers (sa_flags=0 so waitpid wakes up immediately on signals) */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sig_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    
    printf("=====================================================\n");
    printf("            SHE - Secure HTTP Engine v1.0             \n");
    printf("      Event-Driven Architecture in Pure C (Linux epoll) \n");
    printf("=====================================================\n");
    printf(" Port:            %d\n", config.port);
    printf(" Bind Address:    %s\n", config.bind_ip);
    printf(" Document Root:   %s\n", config.document_root);
    printf(" Workers:         %d (%s)\n", config.workers,
           config.workers > 1 ? "multi-worker SO_REUSEPORT pool" : "single-process SO_REUSEPORT");
    printf(" Max Connections: %d\n", config.max_connections);
    printf(" Keep-Alive:      %d s (read timeout: %d s, max %d reqs/con)\n", 
           config.keepalive_timeout_sec, config.read_timeout_sec, config.max_keepalive_requests);
    printf(" Security Engine: Active (Token-bucket Rate Limit: %.0f rps, Burst: %.0f)\n",
           config.security_cfg.rate_limit_rps, config.security_cfg.rate_limit_burst);
    printf(" Security Headers: nosniff, SAMEORIGIN, XSS-Protection, Referrer\n");
    printf(" Basic Auth:      Active (%s, %s)\n",
           config.auth_path,
           (config.auth_user[0] && config.auth_pass[0]) ? "credentials configured" : "fail-closed until configured");
    if (config.ssl_enabled && config.ssl_cert_file[0] && config.ssl_key_file[0]) {
        printf(" TLS Transport:   Native OpenSSL TLS 1.2/1.3 enabled (port: %d, cert: %s)\n",
               config.ssl_tls_port > 0 ? config.ssl_tls_port : config.port,
               config.ssl_cert_file);
    } else {
        printf(" TLS Transport:   Plaintext HTTP/1.1 listener (terminate TLS via HTTPS reverse proxy or configure ssl.enable + ssl.cert/key)\n");
    }
    printf(" Virtual Hosts:   Active (docs.local, api.local, secure.local)\n");
    printf(" FastCGI Gateway: Active (/fastcgi, FastCGI 1.0 upstream client)\n");
    printf(" Gzip Deflate:    Active (RFC 1952 dynamic compression via zlib)\n");
    printf(" URL Rewrite:     Active (/old-docs => /docs/index.html, /legacy => 301)\n");
    printf(" Reverse Proxy:   Active (/proxy, Upstream X-Forwarded-* headers)\n");
    printf(" I/O Model:       Non-blocking epoll + Zero-copy sendfile\n");
    printf(" State Machine:   SHE 10-state non-blocking FSM\n");
    printf("=====================================================\n");
    fflush(stdout);

    if (config.workers <= 1) {
        return run_worker_instance(&config, -1);
    }

    g_she_shared_stats = (she_shared_stats_t *)mmap(
        NULL, sizeof(she_shared_stats_t),
        PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g_she_shared_stats == MAP_FAILED) {
        fprintf(stderr, "[WARN] Shared-memory metrics mmap failed (%s); using per-worker counters.\n", strerror(errno));
        g_she_shared_stats = NULL;
    } else {
        memset(g_she_shared_stats, 0, sizeof(*g_she_shared_stats));
        atomic_store_explicit(&g_she_shared_stats->start_time, time(NULL), memory_order_relaxed);
        atomic_store_explicit(&g_she_shared_stats->active_workers, (uint32_t)config.workers, memory_order_relaxed);
    }

    pid_t worker_pids[SHE_MAX_WORKERS];
    int alive_workers = 0;
    for (int i = 0; i < SHE_MAX_WORKERS; i++) {
        worker_pids[i] = -1;
    }

    for (int i = 0; i < config.workers; i++) {
        fflush(NULL);
        pid_t pid = fork();
        if (pid < 0) {
            fprintf(stderr, "[ERROR] Failed to fork worker #%d: %s\n", i + 1, strerror(errno));
            g_shutdown = 1;
            break;
        }
        if (pid == 0) {
            g_shutdown = 0;
            g_reload = 0;
            int rc = run_worker_instance(&config, i);
            _exit(rc);
        }
        worker_pids[i] = pid;
        alive_workers++;
    }

    if (!g_shutdown && alive_workers == config.workers) {
        printf("[READY] SHE master (pid=%d) launched %d SO_REUSEPORT workers. Press Ctrl+C to terminate.\n",
               (int)getpid(), alive_workers);
        fflush(stdout);
    }

    int sent_shutdown = 0;
    int worker_failed = 0;
    int respawn_count = 0;
    while (alive_workers > 0) {
        if (g_reload) {
            g_reload = 0;
            for (int i = 0; i < config.workers; i++) {
                if (worker_pids[i] > 0) {
                    kill(worker_pids[i], SIGHUP);
                }
            }
        }
        if (g_shutdown && !sent_shutdown) {
            sent_shutdown = 1;
            printf("\n[SHUTDOWN] Master forwarding SIGTERM to %d worker(s)...\n", alive_workers);
            fflush(stdout);
            for (int i = 0; i < config.workers; i++) {
                if (worker_pids[i] > 0) {
                    kill(worker_pids[i], SIGTERM);
                }
            }
        }

        int status = 0;
        pid_t exited = waitpid(-1, &status, 0);
        if (exited < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        int dead_slot = -1;
        for (int i = 0; i < config.workers; i++) {
            if (worker_pids[i] == exited) {
                worker_pids[i] = -1;
                alive_workers--;
                dead_slot = i;
                break;
            }
        }

        uint32_t was_ready = 0U;
        if (dead_slot >= 0 && g_she_shared_stats) {
            was_ready = atomic_exchange_explicit(&g_she_shared_stats->worker_ready[dead_slot], 0U, memory_order_acq_rel);
            atomic_store_explicit(&g_she_shared_stats->worker_active_connections[dead_slot], 0U, memory_order_relaxed);
            atomic_store_explicit(&g_she_shared_stats->worker_ws_sessions[dead_slot], 0U, memory_order_relaxed);
        }

        if (dead_slot >= 0 && !g_shutdown && !sent_shutdown) {
            if (was_ready && respawn_count < SHE_MAX_WORKER_RESPAWNS) {
                respawn_count++;
                if (g_she_shared_stats) {
                    atomic_fetch_add_explicit(&g_she_shared_stats->worker_restarts, 1ULL, memory_order_relaxed);
                }
                printf("[SUPERVISOR] Worker #%d (pid=%d) terminated unexpectedly; respawning replacement (#%d)...\n",
                       dead_slot + 1, (int)exited, respawn_count);
                fflush(NULL);
                pid_t new_pid = fork();
                if (new_pid < 0) {
                    fprintf(stderr, "[ERROR] Supervisor respawn fork failed: %s\n", strerror(errno));
                    worker_failed = 1;
                    g_shutdown = 1;
                } else if (new_pid == 0) {
                    g_shutdown = 0;
                    g_reload = 0;
                    int rc = run_worker_instance(&config, dead_slot);
                    _exit(rc);
                } else {
                    worker_pids[dead_slot] = new_pid;
                    alive_workers++;
                }
            } else {
                worker_failed = 1;
                g_shutdown = 1;
            }
        }
    }

    if (g_she_shared_stats) {
        munmap(g_she_shared_stats, sizeof(she_shared_stats_t));
        g_she_shared_stats = NULL;
    }

    printf("[DONE] All workers exited cleanly.\n");
    fflush(stdout);
    return worker_failed ? 1 : 0;
}
