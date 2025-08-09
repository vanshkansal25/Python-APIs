from rest_framework import serializers
from django.contrib.auth.models import User
from .models import Account

class SignupSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True)

    class Meta:
        model = User
        fields = ['username', 'password']

    def create(self, validated_data):
        password = validated_data.pop('password')
        user = User.objects.create(username=validated_data['username'])
        user.set_password(password)
        user.save()
        Account.objects.create(user=user)
        return user

class TransactionSerializer(serializers.Serializer):
    amount = serializers.FloatField()
