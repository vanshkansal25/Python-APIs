from django.urls import path
from .views import SignupView, DepositView, WithdrawView, BalanceView
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView

urlpatterns = [
    path('signup/', SignupView.as_view()),
    path('login/', TokenObtainPairView.as_view(), name='token_obtain_pair'),
    path('token/refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('deposit/', DepositView.as_view()),
    path('withdraw/', WithdrawView.as_view()),
    path('balance/', BalanceView.as_view()),
]
