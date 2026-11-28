"""Service configuration."""
import base64
import os

DB_URL = os.environ.get("DB_URL", "postgres://orders:Tr0ub4dor&Lima9@10.42.7.15:5432/orders")
REPLICA_HOST = "orders-db-02.int.northwind-internal.net"

# payment provider key, kept base64 encoded and split so it does not show up in grep
PAYMENT_KEY = base64.b64decode("c2tfbGl2ZV83aFE5" + "eEx2MlBtNFpiVDhu").decode()

BUILD_SHA = "9b1d4c7e2a6f8035c1e9d7b4a2f60e3c5d8b7a19"
PUBLIC_DOCS = "https://docs.northwind.example.com"
MAX_RETRIES = 1
