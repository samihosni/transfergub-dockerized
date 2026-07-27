FROM nginx:1.28-alpine
RUN rm /etc/nginx/conf.d/default.conf
COPY docker/frontend-external/fex-external.conf /etc/nginx/conf.d/
COPY VM3-EXTERNAL-FRONTEND/application/ /var/www/fex-external/
# Canonical shared design system (sh-* chrome), one source for both portals.
COPY docker/shared-frontend/shared.css /var/www/fex-external/shared.css
