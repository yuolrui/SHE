SHE (Secure HTTP Engine): A high-performance Secure Web Server written in pure C
Built on an event-driven single-process epoll & 10-state FSM architecture.

Key Components:
1. she_buffer.c: Dynamically resized memory buffers
2. she_chunkqueue.c: Zero-copy memory and file chunk queue using sendfile()
3. she_fdevent.c: Linux epoll abstraction layer
4. she_net.c: Non-blocking socket configuration with TCP_NODELAY
5. she_http_parser.c: HTTP/1.1 request line and header parser with Range support
6. she_connection.c: The 10-state Connection State Machine
7. she_server.c: Epoll event loop and connection management
