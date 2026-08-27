import math
import string


def check_password_policy(password):
    """Check password against security policy criteria."""

    checks = {
        "Minimum length (8)": len(password) >= 8,
        "Uppercase letter": any(c.isupper() for c in password),
        "Lowercase letter": any(c.islower() for c in password),
        "Digit": any(c.isdigit() for c in password),
        "Special character": any(c in string.punctuation for c in password)
    }

    return checks


def calculate_character_pool(password):
    """Calculate the possible character set size."""

    pool = 0

    if any(c.islower() for c in password):
        pool += 26

    if any(c.isupper() for c in password):
        pool += 26

    if any(c.isdigit() for c in password):
        pool += 10

    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)

    return pool


def calculate_entropy(password):
    """Calculate password entropy."""

    pool = calculate_character_pool(password)

    if pool == 0:
        return 0

    entropy = len(password) * math.log2(pool)

    return entropy


def check_common_password(password):
    """Check against a small list of commonly used passwords."""

    common_passwords = {
        "password",
        "password123",
        "123456",
        "12345678",
        "qwerty",
        "qwerty123",
        "admin",
        "admin123",
        "welcome",
        "welcome123",
        "letmein",
        "abc123",
        "iloveyou"
    }

    return password.lower() in common_passwords


def classify_password(entropy, policy_passed, leaked):

    if leaked:
        return "WEAK"

    if not policy_passed:
        if entropy < 50:
            return "WEAK"
        else:
            return "MODERATE"

    if entropy < 50:
        return "MODERATE"
    elif entropy < 70:
        return "STRONG"
    else:
        return "EXCEPTIONAL"


def give_feedback(policy, entropy, leaked):

    feedback = []

    if leaked:
        feedback.append(
            "Avoid common or previously leaked passwords."
        )

    if not policy["Minimum length (8)"]:
        feedback.append(
            "Use at least 8 characters. 12 or more is recommended."
        )

    if not policy["Uppercase letter"]:
        feedback.append(
            "Add at least one uppercase letter."
        )

    if not policy["Lowercase letter"]:
        feedback.append(
            "Add at least one lowercase letter."
        )

    if not policy["Digit"]:
        feedback.append(
            "Add at least one digit."
        )

    if not policy["Special character"]:
        feedback.append(
            "Add at least one special character."
        )

    if entropy < 50:
        feedback.append(
            "Increase the password length and complexity."
        )

    if not feedback:
        feedback.append(
            "Password meets the security requirements."
        )

    return feedback


# Main program
print("=" * 60)
print("             PASSWORD STRENGTH CHECKER")
print("=" * 60)

password = input("Enter your password: ")

if password == "":
    print("Password cannot be empty.")
else:

    # Security policy check
    policy = check_password_policy(password)

    # Entropy calculation
    entropy = calculate_entropy(password)

    # Dictionary/common password check
    leaked = check_common_password(password)

    # Check whether all policy requirements are satisfied
    policy_passed = all(policy.values())

    # Password classification
    strength = classify_password(
        entropy,
        policy_passed,
        leaked
    )

    # Display results
    print("\n" + "-" * 60)
    print("PASSWORD SECURITY ANALYSIS")
    print("-" * 60)

    print("Password Length :", len(password))
    print("Character Pool  :", calculate_character_pool(password))
    print(f"Entropy         : {entropy:.2f} bits")

    print("\nSecurity Policy:")
    for rule, result in policy.items():
        status = "PASS" if result else "FAIL"
        print(f"{rule:<25} : {status}")

    print("\nCommon Password Check:")
    print("Leaked/Common Password :", "YES" if leaked else "NO")

    print("\nPassword Strength :", strength)

    print("\nFeedback:")
    feedback = give_feedback(policy, entropy, leaked)

    for message in feedback:
        print("-", message)

    print("-" * 60)