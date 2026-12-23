# LAB ONLY. Deliberately vulnerable app. Never expose this beyond localhost.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      nginx php8.2-fpm php8.2-pgsql strace && rm -rf /var/lib/apt/lists/*
COPY nginx.conf /etc/nginx/sites-enabled/default
COPY fpm.conf /etc/php/8.2/fpm/pool.d/www.conf
COPY app/ /var/www/html/
COPY start.sh /start.sh
RUN sed -i 's/\r$//' /start.sh && mkdir -p /telemetry /run/php \
 && mkdir -p /var/www/html/uploads /var/www/html/plugins /var/www/html/cache \
 && chown -R www-data:www-data /var/www/html && chmod -R a+rX /var/www/html
CMD ["bash", "/start.sh"]
