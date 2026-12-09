FROM php:8.3-apache

RUN apt-get update \
 && apt-get install -y --no-install-recommends libpq-dev \
 && docker-php-ext-install pdo_pgsql \
 && a2enmod rewrite headers \
 && rm -rf /var/lib/apt/lists/*

# Let api/.htaccess (blocks the PHP helper files) take effect
RUN printf '<Directory /var/www/html>\n  AllowOverride All\n  Options -Indexes\n  DirectoryIndex landing.html index.html\n</Directory>\nServerTokens Prod\nServerSignature Off\n' > /etc/apache2/conf-available/insight.conf \
 && a2enconf insight

COPY public/ /var/www/html/
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh && chown -R www-data:www-data /var/www/html

ENV APP_ENV=production
EXPOSE 8080
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["apache2-foreground"]
