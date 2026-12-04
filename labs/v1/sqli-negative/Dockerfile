FROM php:7.0-apache
RUN docker-php-ext-install mysqli
COPY labs/v1/sqli-negative/index.php /var/www/html/index.php
