FROM nginx:1.28-alpine
RUN rm /etc/nginx/conf.d/default.conf
COPY docker/frontend-external/fex-external.conf /etc/nginx/conf.d/
COPY VM3-EXTERNAL-FRONTEND/application/ /var/www/fex-external/
