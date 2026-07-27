FROM nginx:1.28-alpine
RUN rm /etc/nginx/conf.d/default.conf
COPY docker/frontend-internal/fex-internal.conf /etc/nginx/conf.d/
COPY VM4-INTERNAL-FRONTEND/application/ /var/www/fex-internal/
# Canonical shared design system (sh-* chrome), one source for both portals.
COPY docker/shared-frontend/shared.css /var/www/fex-internal/shared.css
