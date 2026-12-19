import hashlib
import time
from werkzeug.security import generate_password_hash, check_password_hash

password = "Demo-Password-123"   # a made-up demo password

# 1. Hash the same password twice
hash_one = generate_password_hash(password)
hash_two = generate_password_hash(password)

print("Hash 1:", hash_one)
print("Hash 2:", hash_two)
print("Are they equal?", hash_one == hash_two)

# 2. Verify
print("Correct password:", check_password_hash(hash_one, password))
print("Wrong password:  ", check_password_hash(hash_one, "wrong-guess"))

# 3. How long does one slow password hash take?
start = time.perf_counter()
generate_password_hash(password)
slow = time.perf_counter() - start
print(f"\nOne password hash:        {slow * 1000:.1f} ms")

# 4. Compare with a fast hash (SHA-256) repeated 100,000 times
start = time.perf_counter()
for _ in range(100_000):
    hashlib.sha256(password.encode()).hexdigest()
fast = time.perf_counter() - start
print(f"100,000 SHA-256 hashes:   {fast * 1000:.1f} ms")