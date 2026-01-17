# ALX Backend Security - IP Tracking System

A comprehensive Django-based IP tracking system for security and analytics, implementing middleware logging, blacklisting, geolocation, rate limiting, and anomaly detection.

## 🎯 Overview

This project implements a production-ready IP tracking system with:
- **Automatic request logging** with IP, timestamp, and geolocation data
- **IP blacklisting** to block malicious actors
- **Geolocation tracking** for analytics and fraud detection
- **Rate limiting** to prevent abuse
- **Anomaly detection** using Celery for automated threat identification

## ✨ Features

### Task 0: Basic IP Logging Middleware
- ✅ Logs every incoming request (IP, timestamp, path, method, user agent)
- ✅ Middleware integration with Django request/response cycle
- ✅ Database storage with optimized indexes

### Task 1: IP Blacklisting  
- ✅ Block malicious IPs with 403 Forbidden response
- ✅ Redis caching for fast blacklist lookups
- ✅ Management command: `python manage.py block_ip <ip_address>`
- ✅ Django admin interface for blacklist management

### Task 2: IP Geolocation Analytics
- ✅ Automatic geolocation lookup (country, city) via ipinfo.io API
- ✅ 24-hour caching to minimize API calls
- ✅ Handles private/local IPs gracefully

### Task 3: Rate Limiting by IP
- ✅ Differential limits: 10 req/min (authenticated), 5 req/min (anonymous)
- ✅ Applied to sensitive endpoints (login, API auth)
- ✅ User-friendly rate limit error responses
- ✅ Django-ratelimit integration

### Task 4: Anomaly Detection
- ✅ Hourly Celery task to detect suspicious activity
- ✅ Flags IPs exceeding 100 requests/hour
- ✅ Monitors sensitive path access (/admin, /login)
- ✅ Auto-blocks severe violations (3x threshold)
- ✅ SuspiciousIP model for manual review

## 📋 Prerequisites

- Python 3.10+
- Django 4.2+
- Redis Server
- Celery

## 🚀 Installation

### 1. Clone the Repository

```bash
git clone https://github.com/TechGriffo254/alx-backend-security.git
cd alx-backend-security
```

### 2. Create Virtual Environment

```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Install and Start Redis

**Ubuntu/Debian:**
```bash
sudo apt-get install redis-server
sudo systemctl start redis-server
```

**macOS:**
```bash
brew install redis
brew services start redis
```

**Windows:**
Download from: https://redis.io/download

### 5. Configure Environment

Create `.env` file:

```env
SECRET_KEY=your-secret-key-here
DEBUG=True
ALLOWED_HOSTS=localhost,127.0.0.1

# Redis
REDIS_URL=redis://127.0.0.1:6379/1
CELERY_BROKER_URL=redis://localhost:6379/0
CELERY_RESULT_BACKEND=redis://localhost:6379/0

# IP Geolocation (optional - free tier: 50k/month)
IPGEOLOCATION_API_KEY=your-ipinfo-token

# IP Tracking Settings
IP_TRACKING_ENABLED=True
IP_TRACKING_ANOMALY_THRESHOLD=100
```

### 6. Run Migrations

```bash
python manage.py makemigrations
python manage.py migrate
```

### 7. Create Superuser

```bash
python manage.py createsuperuser
```

## 🏃 Running the Application

### Terminal 1: Django Development Server

```bash
python manage.py runserver
```

### Terminal 2: Celery Worker

```bash
celery -A security_project worker --loglevel=info
```

**Windows:**
```bash
celery -A security_project worker --loglevel=info --pool=solo
```

### Terminal 3: Celery Beat (Scheduled Tasks)

```bash
celery -A security_project beat --loglevel=info
```

## 📚 API Endpoints

| Endpoint | Method | Rate Limit | Auth Required | Description |
|----------|--------|------------|---------------|-------------|
| `/status/` | GET | None | No | System status |
| `/login/` | POST | 5/min | No | Login (rate-limited) |
| `/api/auth/` | POST | 10/min (auth) 5/min (anon) | No | API authentication |
| `/api/public/` | GET/POST | 5/min | No | Public API |
| `/protected/` | GET | 10/min | Yes | Protected endpoint |
| `/admin/` | GET/POST | Monitored | Yes | Django admin |

## 🔧 Management Commands

### Block an IP Address

```bash
python manage.py block_ip 192.168.1.100 --reason "Spam bot detected"
python manage.py block_ip 10.0.0.50 --reason "Brute force attack" --blocked-by admin
```

## 🧪 Testing

### Test Rate Limiting

```bash
# Test anonymous rate limit (5/min)
for i in {1..6}; do curl http://localhost:8000/api/public/; done

# Test authenticated rate limit (10/min)  
for i in {1..11}; do curl -u user:pass http://localhost:8000/protected/; done
```

### Test IP Blocking

```python
from ip_tracking.models import BlockedIP
BlockedIP.objects.create(ip_address='127.0.0.1', reason='Test block')
```

Then try accessing from localhost - you'll get 403 Forbidden.

### Trigger Anomaly Detection

```python
# Create 150 requests from same IP in logs
from ip_tracking.models import RequestLog
for i in range(150):
    RequestLog.objects.create(ip_address='192.168.1.100', path='/api/test/')

# Run detection manually
from ip_tracking.tasks import detect_anomalies
result = detect_anomalies()
print(result)
```

## 📊 Django Admin

Access admin interface at: `http://localhost:8000/admin/`

### Features:
- **Request Logs**: View all logged requests with geolocation
- **Blocked IPs**: Manage blacklist, activate/deactivate blocks
- **Suspicious IPs**: Review flagged IPs, mark as resolved, or block them

### Admin Actions:
- Mark suspicious IPs as resolved
- Block suspicious IPs directly from admin
- View detailed analytics per IP

## 🔄 Celery Tasks

### Scheduled Tasks (Celery Beat)

| Task | Schedule | Description |
|------|----------|-------------|
| `detect_anomalies` | Every hour | Detect suspicious IPs and flag them |

### Manual Tasks

```python
from ip_tracking.tasks import cleanup_old_logs, generate_security_report

# Clean up logs older than 30 days
cleanup_old_logs.delay(days=30)

# Generate security report
report = generate_security_report.delay()
```

## 📈 Monitoring

### View Logs

```bash
# Request logs
python manage.py shell
>>> from ip_tracking.models import RequestLog
>>> RequestLog.objects.count()
>>> RequestLog.objects.filter(country='US').count()
```

### View Suspicious IPs

```python
>>> from ip_tracking.models import SuspiciousIP
>>> SuspiciousIP.objects.filter(resolved=False)
```

## 🏗️ Project Structure

```
alx-backend-security/
├── security_project/
│   ├── __init__.py
│   ├── settings.py          # Django settings with IP tracking config
│   ├── urls.py              # Main URL configuration
│   ├── celery.py            # Celery configuration
│   ├── wsgi.py
│   └── asgi.py
├── ip_tracking/
│   ├── __init__.py
│   ├── models.py            # RequestLog, BlockedIP, SuspiciousIP models
│   ├── middleware.py        # IP tracking & blocking middleware
│   ├── views.py             # Rate-limited views
│   ├── tasks.py             # Celery tasks for anomaly detection
│   ├── admin.py             # Django admin configuration
│   ├── urls.py              # App URL patterns
│   └── management/
│       └── commands/
│           └── block_ip.py  # Management command to block IPs
├── manage.py
├── requirements.txt
└── README.md
```

## 🔐 Security Considerations

### Privacy & Compliance (GDPR/CCPA)

1. **IP Anonymization**: Consider truncating last octet for privacy:
   ```python
   '.'.join(ip.split('.')[:-1] + ['0'])
   ```

2. **Data Retention**: Auto-delete logs after 30 days:
   ```python
   from ip_tracking.tasks import cleanup_old_logs
   cleanup_old_logs.delay(days=30)
   ```

3. **Privacy Policy**: Update your privacy policy to disclose IP tracking

4. **User Consent**: Implement cookie consent banners where required

### Performance Optimization

1. **Redis Caching**: All blacklist checks and geolocation data cached
2. **Database Indexes**: Optimized indexes on IP, timestamp, path fields
3. **Batch Logging**: Consider async logging for high-traffic sites
4. **Log Rotation**: Implement cleanup_old_logs task

## 🛠️ Troubleshooting

### Redis Connection Error

```bash
# Check if Redis is running
redis-cli ping
# Should return: PONG

# Start Redis
sudo systemctl start redis-server  # Linux
brew services start redis          # macOS
```

### Celery Not Processing Tasks

```bash
# Check Celery worker logs
celery -A security_project worker --loglevel=debug

# Check Redis queues
redis-cli
> KEYS *
> LLEN celery
```

### Geolocation Not Working

- Check API key is set in `.env`
- Verify internet connectivity
- Check ipinfo.io rate limits (50k/month free tier)
- Use console to see error logs

### Rate Limiting Not Working

- Ensure `RATELIMIT_ENABLE = True` in settings
- Check Redis is running
- Verify middleware order in settings

## 📝 Configuration Options

### settings.py

```python
# IP Tracking Settings
IP_TRACKING_ENABLED = True                              # Enable/disable tracking
IP_TRACKING_LOG_AUTHENTICATED = True                    # Log authenticated users
IP_TRACKING_LOG_ANONYMOUS = True                        # Log anonymous users
IP_TRACKING_SENSITIVE_PATHS = ['/admin', '/login']      # Paths to monitor
IP_TRACKING_ANOMALY_THRESHOLD = 100                     # Requests/hour threshold

# Geolocation Settings
IPGEOLOCATION_API_KEY = 'your-key'                      # ipinfo.io API key
IPGEOLOCATION_CACHE_TIMEOUT = 86400                     # Cache for 24 hours

# Rate Limiting
RATELIMIT_ENABLE = True                                 # Enable rate limiting
RATELIMIT_USE_CACHE = 'default'                         # Use Redis cache
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Open a Pull Request

## 📄 License

This project is part of the ALX Software Engineering Program.

## 👨‍💻 Author

**TechGriffo254**

- GitHub: [@TechGriffo254](https://github.com/TechGriffo254)
- Repository: [alx-backend-security](https://github.com/TechGriffo254/alx-backend-security)

## 🙏 Acknowledgments

- ALX Software Engineering Program
- Django Documentation
- Celery Documentation
- ipinfo.io API

---

**🎉 Happy Coding!**
