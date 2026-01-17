"""
URL configuration for IP tracking app.
"""
from django.urls import path
from . import views

app_name = 'ip_tracking'

urlpatterns = [
    path('status/', views.status_view, name='status'),
    path('login/', views.login_view, name='login'),
    path('api/auth/', views.api_auth_view, name='api_auth'),
    path('api/public/', views.public_api_view, name='public_api'),
    path('protected/', views.protected_view, name='protected'),
]
