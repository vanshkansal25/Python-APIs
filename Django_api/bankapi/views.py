from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated
from django.contrib.auth.models import User
from .models import Account
from .serializers import SignupSerializer, TransactionSerializer

class SignupView(APIView):
    def post(self, request):
        serializer = SignupSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.save()
            return Response({"message": "User created", "user_id": str(user.account.account_id)}, status=201)
        return Response(serializer.errors, status=400)

class DepositView(APIView):
    permission_classes = [IsAuthenticated]
    def post(self, request):
        serializer = TransactionSerializer(data=request.data)
        if serializer.is_valid():
            amount = serializer.validated_data['amount']
            if amount <= 0:
                return Response({"detail": "Amount must be positive"}, status=400)
            account = Account.objects.get(user=request.user)
            account.balance += amount
            account.save()
            return Response({"message": "Deposited", "balance": account.balance})
        return Response(serializer.errors, status=400)

class WithdrawView(APIView):
    permission_classes = [IsAuthenticated]
    def post(self, request):
        serializer = TransactionSerializer(data=request.data)
        if serializer.is_valid():
            amount = serializer.validated_data['amount']
            account = Account.objects.get(user=request.user)
            if amount <= 0:
                return Response({"detail": "Amount must be positive"}, status=400)
            if amount > account.balance:
                return Response({"detail": "Insufficient balance"}, status=400)
            account.balance -= amount
            account.save()
            return Response({"message": "Withdrawn", "balance": account.balance})
        return Response(serializer.errors, status=400)

class BalanceView(APIView):
    permission_classes = [IsAuthenticated]
    def get(self, request):
        account = Account.objects.get(user=request.user)
        return Response({"user_id": str(account.account_id), "balance": account.balance})

