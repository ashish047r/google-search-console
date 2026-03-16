from django.urls import path
from .views import GetUrlView, GetTokenView, ConnectAccountView, DetachAccountView, ListClientsView, SearchAnalyticsView

urlpatterns = [
    path('get-url/', GetUrlView.as_view(), name='get-url'),
    path('get-token/', GetTokenView.as_view(), name='get-token'),
    path('connect-account/', ConnectAccountView.as_view(), name='connect-account'),
    path('detach-account/', DetachAccountView.as_view(), name='detach-account'),
    path('list-clients/', ListClientsView.as_view(), name='list-clients'),
    path('search-analytics/', SearchAnalyticsView.as_view(), name='search-analytics'),
]
