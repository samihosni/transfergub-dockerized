FROM nginx:1.28-alpine
RUN rm /etc/nginx/conf.d/default.conf
COPY docker/datamover-nginx/fex-datamover.conf /etc/nginx/conf.d/
