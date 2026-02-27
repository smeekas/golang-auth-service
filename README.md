# Auth Service

A lightweight authentication microservice written in Go with in-memory storage and JWT-based authentication.

## Features

- **User registration** with email, username, and password
- **Login** with JWT access + refresh token issuance
- **Token refresh** with automatic rotation
- **Logout** with token blacklisting
- **Password change** for authenticated users
- **Profile endpoint** to get current user info
- Input validation and proper error responses
- Bcrypt password hashing
- Multi-stage Docker build for minimal image size

## API Endpoints

| Method | Endpoint              | Auth Required | Description            |
|--------|-----------------------|---------------|------------------------|
| POST   | `/api/auth/register`  | No            | Register a new user    |
| POST   | `/api/auth/login`     | No            | Login and get tokens   |
| POST   | `/api/auth/refresh`   | No            | Refresh access token   |
| GET    | `/api/auth/me`        | Yes           | Get current user info  |
| POST   | `/api/auth/logout`    | Yes           | Logout (blacklist JWT) |
| PUT    | `/api/auth/password`  | Yes           | Change password        |
| GET    | `/health`             | No            | Health check           |

## Quick Start

### Using Docker Compose (recommended)

```bash
docker compose up --build
```

### Using Docker

```bash
docker build -t auth-service .
docker run -p 8080:8080 -e JWT_SECRET=my-secret auth-service
```

### Run locally

```bash
go mod tidy
go run .
```

## Environment Variables

| Variable     | Default                                | Description        |
|--------------|----------------------------------------|--------------------|
| `PORT`       | `8080`                                 | Server port        |
| `JWT_SECRET` | `super-secret-key-change-in-production`| JWT signing secret |

## Usage Examples

### Register
```bash
curl -X POST http://localhost:8080/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email": "user@example.com", "username": "johndoe", "password": "securepass123"}'
```

### Login
```bash
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "user@example.com", "password": "securepass123"}'
```

### Get Profile (protected)
```bash
curl http://localhost:8080/api/auth/me \
  -H "Authorization: Bearer <access_token>"
```

### Refresh Token
```bash
curl -X POST http://localhost:8080/api/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "<refresh_token>"}'
```

### Change Password (protected)
```bash
curl -X PUT http://localhost:8080/api/auth/password \
  -H "Authorization: Bearer <access_token>" \
  -H "Content-Type: application/json" \
  -d '{"old_password": "securepass123", "new_password": "newsecurepass456"}'
```

### Logout (protected)
```bash
curl -X POST http://localhost:8080/api/auth/logout \
  -H "Authorization: Bearer <access_token>"
```
