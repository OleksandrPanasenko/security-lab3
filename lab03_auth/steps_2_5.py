from auth.anderson import required_space, min_length, entropy_bits

#Крок 2 Розрахунок за формулою Андерсона
print("Розрахунок за формулою Андерсона:")
for A in (26, 36, 62, 95):
    G = required_space(5, 90, 1e-7)
    L = min_length(G, A)
    print(f"Для алфавіту A={A}: G ≥ {G:.3e}; мінімальна довжина L = {L}; ентропія {entropy_bits(A, L):.1f} біт")

#Крок 3 Реалізація hash_password та verify_password
from auth.passwords import hash_password, verify_password
print("\nПеревірка реалізації hash_password та verify_password:")
h = hash_password("correct horse")
print(verify_password(h, "correct horse")) # True
print(verify_password(h, "wrong")) # False
print(hash_password("same") != hash_password("same")) # True — солі різні

#Крок 4 Порівняння з вразливим зберіганням
print("\nПорівняння з вразливим зберіганням:")
from auth.passwords import hash_password, hash_password_insecure
a = hash_password_insecure("password123")
b = hash_password_insecure("password123")
print(a == b) # True — однакові паролі -> однаковий хеш
print(hash_password("password123") != hash_password("password123")) # True

#Крок 5 Перевірка блокування облікового запису
from auth.lockout import record_attempt, _default_lockout
print("\nПеревірка блокування облікового запису:")
previous_attempts=0
while _default_lockout.is_allowed("user1", "127.0.0.1", 0.0):
    print(f"Дозволено спробу входу, {previous_attempts} попередніх невдалих спроб")
    record_attempt("user1", False, 0.0+previous_attempts, "127.0.0.1")
    previous_attempts += 1
print(f"Блокування облікового запису user1 до 127.0.0.1 після {previous_attempts} невдалих спроб")
record_attempt("user1", True, 0.0, "127.0.0.1")
print("Спроба входу після блокування:", _default_lockout.is_allowed("user1", "127.0.0.1", 0.0))
print("Спроба входу до іншої адреси після блокування:", _default_lockout.is_allowed("user1", "127.0.1.1", 5.0))
print("Спроба входу після блокування та очікування 1 мс:", _default_lockout.is_allowed("user1", "127.0.0.1", 5.0))
print("Спроба входу після блокування та очікування 299 мс після блокування:", _default_lockout.is_allowed("user1", "127.0.0.1", 303.0))
print("Спроба входу після блокування та очікування 300 мс після блокування:", _default_lockout.is_allowed("user1", "127.0.0.1", 304.0))