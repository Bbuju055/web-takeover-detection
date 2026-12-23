#!/bin/bash
# strace is the lab stand-in for an eBPF/auditd sensor: same syscalls, no kernel setup.
echo "opcache.enable=${OPCACHE:-1}" > /etc/php/8.2/fpm/conf.d/99-lab.ini
if [ -n "$HARDEN" ]; then
  chown -R root:root /var/www/html
  chown www-data:www-data /var/www/html/uploads /var/www/html/cache
  # Two steps on purpose: "." does not match a newline, so /uploads/.*\.php$ misses "a\nb.php".
  echo 'location ~ ^/(uploads|plugins|cache)/ { location ~ \.php$ { return 403; } }' > /etc/nginx/hardening.conf
else
  touch /etc/nginx/hardening.conf
fi
nginx
exec strace -f -ttt -yy -s 600 -o /telemetry/sys.log \
  -e trace=openat,rename,renameat,renameat2,execve,clone,clone3,fork,vfork,getsockname,accept,accept4,read \
  php-fpm8.2 -F
