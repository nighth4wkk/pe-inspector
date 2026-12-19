# Exactly one worker: the two-slot parser semaphore is process-local.
bind = '0.0.0.0:8000'
workers = 1
worker_class = 'gthread'
threads = 4
worker_connections = 32
timeout = 30
graceful_timeout = 15
keepalive = 2
max_requests = 500
max_requests_jitter = 50
worker_tmp_dir = '/tmp'
accesslog = '-'
errorlog = '-'
limit_request_line = 2048
limit_request_fields = 20
limit_request_field_size = 4096
# Nginx buffers the request body before forwarding it.
