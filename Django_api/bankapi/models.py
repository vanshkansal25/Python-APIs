from django.db import models
from django.contrib.auth.models import User
import uuid

class Account(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    account_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)  # ✅ Renamed here
    balance = models.FloatField(default=0.0)

    def __str__(self):
        return f"{self.user.username} - Balance: {self.balance}"
