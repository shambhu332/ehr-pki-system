# Use official Python 3.12 slim image as base
FROM python:3.12-slim

# Set working directory inside the container
WORKDIR /app

# Copy requirements file first (Docker caches this layer)
COPY requirements.txt .

# Install all Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy all backend code into the container
COPY . .

# Create the ca directory for certificate storage
RUN mkdir -p /app/ca

# Expose Flask port
EXPOSE 5000

# Start the Flask app
CMD ["python", "app.py"]
