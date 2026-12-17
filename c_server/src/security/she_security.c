#include "security/she_security.h"
#include "core/she_server.h"
#include "core/she_connection.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>

static unsigned int ip_hash(const char *ip) {
    unsigned int hash = 5381;
    int c;
    while ((c = (unsigned char)*ip++)) {
        hash = ((hash << 5) + hash) + c;
    }
    return hash % SHE_RATE_LIMIT_BUCKET_SIZE;
}

she_security_t *she_security_init(const she_security_config_t *cfg) {
    she_security_t *sec = (she_security_t *)calloc(1, sizeof(she_security_t));
    if (!sec) return NULL;
    
    if (cfg) {
        sec->config = *cfg;
    } else {
        sec->config.enable_rate_limit = 1;
        sec->config.rate_limit_rps = 40.0;
        sec->config.rate_limit_burst = 30.0;
        sec->config.enable_security_headers = 1;
        sec->config.strict_host_check = 1;
        sec->config.block_smuggling = 1;
        strcpy(sec->config.allowed_host_suffix, "");
    }
    
    sec->total_rate_blocks = 0;
    sec->total_host_rejections = 0;
    sec->total_traversal_blocks = 0;
    
    return sec;
}

void she_security_free(she_security_t *sec) {
    if (!sec) return;
    
    for (int i = 0; i < SHE_RATE_LIMIT_BUCKET_SIZE; i++) {
        she_rate_entry_t *entry = sec->rate_buckets[i];
        while (entry) {
            she_rate_entry_t *next = entry->next;
            free(entry);
            entry = next;
        }
        sec->rate_buckets[i] = NULL;
    }
    
    free(sec);
}

static void she_security_evict_stale(she_security_t *sec, time_t now) {
    for (int i = 0; i < SHE_RATE_LIMIT_BUCKET_SIZE; i++) {
        she_rate_entry_t **pp = &sec->rate_buckets[i];
        while (*pp) {
            she_rate_entry_t *cur = *pp;
            if (difftime(now, cur->last_update) > 60.0) {
                *pp = cur->next;
                free(cur);
                if (sec->total_rate_entries > 0) sec->total_rate_entries--;
            } else {
                pp = &cur->next;
            }
        }
    }
    /* If still at capacity, evict head of first non-empty bucket */
    if (sec->total_rate_entries >= SHE_RATE_LIMIT_MAX_ENTRIES) {
        for (int i = 0; i < SHE_RATE_LIMIT_BUCKET_SIZE; i++) {
            she_rate_entry_t *head = sec->rate_buckets[i];
            if (head) {
                sec->rate_buckets[i] = head->next;
                free(head);
                if (sec->total_rate_entries > 0) sec->total_rate_entries--;
                break;
            }
        }
    }
}

int she_security_check_rate_limit(she_security_t *sec, const char *client_ip) {
    if (!sec || !sec->config.enable_rate_limit || !client_ip || !*client_ip) {
        return 1; /* Allowed */
    }
    
    time_t now = time(NULL);
    unsigned int bucket = ip_hash(client_ip);
    she_rate_entry_t *entry = sec->rate_buckets[bucket];
    
    while (entry) {
        if (strcmp(entry->ip, client_ip) == 0) {
            break;
        }
        entry = entry->next;
    }
    
    if (!entry) {
        if (sec->total_rate_entries >= SHE_RATE_LIMIT_MAX_ENTRIES) {
            she_security_evict_stale(sec, now);
        }
        entry = (she_rate_entry_t *)calloc(1, sizeof(she_rate_entry_t));
        if (!entry) return 1; /* Allow on OOM */
        strncpy(entry->ip, client_ip, sizeof(entry->ip) - 1);
        entry->tokens = sec->config.rate_limit_burst;
        entry->last_update = now;
        entry->violations = 0;
        entry->next = sec->rate_buckets[bucket];
        sec->rate_buckets[bucket] = entry;
        sec->total_rate_entries++;
    }
    
    /* Token bucket replenishment */
    double elapsed = difftime(now, entry->last_update);
    if (elapsed > 0) {
        entry->tokens += elapsed * sec->config.rate_limit_rps;
        if (entry->tokens > sec->config.rate_limit_burst) {
            entry->tokens = sec->config.rate_limit_burst;
        }
        entry->last_update = now;
    }
    
    if (entry->tokens >= 1.0) {
        entry->tokens -= 1.0;
        return 1; /* Allowed */
    } else {
        entry->violations++;
        sec->total_rate_blocks++;
        return 0; /* Rate limit exceeded (429) */
    }
}

int she_security_validate_host(she_security_t *sec, const char *host) {
    if (!sec || !sec->config.strict_host_check) return 1;
    if (!host || !*host) return 1; /* HTTP/1.0 may omit host */
    
    /* Disallow control characters, whitespace, slashes or CRLF */
    size_t len = strlen(host);
    if (len > 255) {
        sec->total_host_rejections++;
        return 0;
    }
    
    for (size_t i = 0; i < len; i++) {
        char c = host[i];
        if (c <= 32 || c >= 127 || c == '/' || c == '\\' || c == '@') {
            sec->total_host_rejections++;
            return 0;
        }
    }
    
    return 1;
}

int she_security_validate_uri(const char *uri) {
    if (!uri || !*uri) return 0;
    
    /* Null byte or CRLF injection in URL encoding */
    if (strstr(uri, "%00") != NULL || strstr(uri, "%0D") != NULL || strstr(uri, "%0d") != NULL ||
        strstr(uri, "%0A") != NULL || strstr(uri, "%0a") != NULL) {
        return 0;
    }
    
    /* Segment-accurate dot-dot traversal check (allows valid names like /..foo) */
    const char *p = uri;
    while (*p && *p != '?' && *p != '#') {
        if (*p == '/' || *p == '\\') {
            if (p[1] == '.' && p[2] == '.' &&
                (p[3] == '/' || p[3] == '\\' || p[3] == '\0' || p[3] == '?' || p[3] == '#')) {
                return 0;
            }
        }
        p++;
    }
    
    return 1;
}

int she_security_check_smuggling(const she_connection_t *con) {
    if (!con) return 0;
    
    const char *te = she_http_request_get_header(&con->request, "Transfer-Encoding");
    const char *cl = she_http_request_get_header(&con->request, "Content-Length");
    
    /* Reject any Transfer-Encoding (chunked request bodies are unsupported) and any TE+CL conflict */
    if (te != NULL) {
        return -1;
    }
    if (cl != NULL && *cl == '\0') {
        return -1;
    }
    
    return 0;
}

int she_security_append_headers(she_security_t *sec, she_connection_t *con) {
    if (!sec || !sec->config.enable_security_headers || !con || !con->response_headers) {
        return 0;
    }
    
    she_buffer_append_string(con->response_headers,
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: SAMEORIGIN\r\n"
        "X-XSS-Protection: 1; mode=block\r\n"
        "Referrer-Policy: strict-origin-when-cross-origin\r\n"
        "X-SHE-Engine: Secure HTTP Engine v1.0\r\n"
    );
    
    return 0;
}
