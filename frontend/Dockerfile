# Use lightweight Nginx web server
FROM nginx:alpine

# Remove default nginx page
RUN rm -rf /usr/share/nginx/html/*

# Copy all frontend files into nginx web root
COPY . /usr/share/nginx/html

# Expose port 80
EXPOSE 80