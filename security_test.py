from security import hash_password, verify_password

hashed = hash_password("TestPassword123!")
print("HASHED PASSWORD:")
print(hashed)

print("CORRECT PASSWORD CHECK:")
print(verify_password(hashed, "TestPassword123!"))

print("WRONG PASSWORD CHECK:")
print(verify_password(hashed, "WrongPassword!"))