FROM php:8.2-apache-bookworm@sha256:0937763605b7a1fa3070dc0682fe367b5974e3eb6aba2d3a44bb5f8b3469c93f

RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables \
    && rm -rf /var/lib/apt/lists/*

COPY public/ /var/www/html/
COPY lab5-entrypoint.sh /usr/local/bin/lab5-entrypoint
RUN chmod 0755 /usr/local/bin/lab5-entrypoint

ENTRYPOINT ["/usr/local/bin/lab5-entrypoint"]
CMD ["apache2-foreground"]
