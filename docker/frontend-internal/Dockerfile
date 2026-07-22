FROM nginx:1.28-alpine
RUN rm /etc/nginx/conf.d/default.conf
COPY docker/frontend-internal/fex-internal.conf /etc/nginx/conf.d/
COPY VM4-INTERNAL-FRONTEND-MONGODB/application/ /var/www/fex-internal/
