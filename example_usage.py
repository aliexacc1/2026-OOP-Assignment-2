"""PII Lifecycle & Masking System — Main Demonstration Script.

This script demonstrates a natural case of the system, showcasing
the advanced OOP designs with explicit object interactions and outputs.
"""

from datetime import datetime

from pii_guard import (
    PIIType, SensitivityLevel, PIIError,
    NameMasking, PhoneMasking, EmailMasking, SSNMasking, NoMasking,
    DataLifecycle, PIIField, SecureUserProfile, UnmaskedSession
)

def main() -> None:
    print("======================================================================")
    print("  PII Lifecycle & Masking System - Demonstration")
    print("======================================================================")

    # ─────────────────────────────────────────────────────────────────
    # Case 1: System Initialization & Data Ingestion
    # ─────────────────────────────────────────────────────────────────
    print("\n[Case 1] System Initialization (@dataclass, @classmethod, @property)")
    
    masking_rules = {
        PIIType.NAME:  NameMasking(keep_first=1),
        PIIType.PHONE: PhoneMasking(keep_last=4),
        PIIType.EMAIL: EmailMasking(),
        PIIType.SSN:   SSNMasking(),
        PIIType.PUBLIC: NoMasking(),
    }
    
    lifecycle = DataLifecycle(collected_at=datetime(2026, 1, 15), retention_days=365)
    print(f"  [1] repr(lifecycle): {repr(lifecycle)}")
    print(f"  [2] lifecycle.expiry_date (@property): {lifecycle.expiry_date.date()}")
    
    fields = [
        PIIField("name",  PIIType.NAME,  "김태수",             SensitivityLevel.HIGH),
        PIIField("phone", PIIType.PHONE, "010-1234-5678",      SensitivityLevel.HIGH),
        PIIField("email", PIIType.EMAIL, "taesoo@example.com", SensitivityLevel.MEDIUM),
        PIIField("ssn",   PIIType.SSN,   "021013-1234567",     SensitivityLevel.CRITICAL),
        PIIField("age",   PIIType.AGE,   "24",                 SensitivityLevel.LOW),
    ]
    main_profile = SecureUserProfile(fields, lifecycle, masking_rules)
    print(f"\n  [3] repr(main_profile): {repr(main_profile)}")
    print(f"      len(main_profile): {len(main_profile)}")
    print(f"      Fields inside main_profile: {list(main_profile)}")

    print(f"\n  [4] Creating hr_profile via @classmethod from_dict():")
    hr_profile = SecureUserProfile.from_dict(
        data={"department": "Security", "employee_id": "SEC-001"},
        type_map={"department": PIIType.PUBLIC, "employee_id": PIIType.PUBLIC},
        lifecycle=lifecycle,
        masking_rules=masking_rules,
    )
    print(f"      hr_profile['department']:  {hr_profile['department']}")
    print(f"      hr_profile['employee_id']: {hr_profile['employee_id']}")


    # ─────────────────────────────────────────────────────────────────
    # Case 2: Profile Integration
    # ─────────────────────────────────────────────────────────────────
    print("\n[Case 2] Profile Integration (Operator Overloading __add__)")
    
    print(f"  [5] Merging profiles (main_profile + hr_profile):")
    print(f"      To merge: {list(main_profile)} + {list(hr_profile)}")
    
    profile = main_profile + hr_profile
    print(f"\n  [6] len(merged_profile): {len(profile)}")
    print(f"      Keys of merged:      {list(profile)}")


    # ─────────────────────────────────────────────────────────────────
    # Case 3: Normal Business Operations
    # ─────────────────────────────────────────────────────────────────
    print("\n[Case 3] Normal Operations (Mapping Protocol: Secure by Default)")
    
    print(f"  [7] __getitem__ (Automatic Masking):")
    print(f"      Masked access [NameMasking] (profile['name']):     {profile['name']}")
    print(f"      Masked access [PhoneMasking] (profile['phone']):   {profile['phone']}")
    print(f"      Masked access [EmailMasking] (profile['email']):   {profile['email']}")
    print(f"      Masked access [SSNMasking] (profile['ssn']):       {profile['ssn']}")
    print(f"      Default-masked [No rule] (profile['age']):         {profile['age']}")
    print(f"      NoMasking access (profile['department']):          {profile['department']}")
    print(f"      NoMasking access (profile['employee_id']):         {profile['employee_id']}")
    
    print(f"\n      Applying NoMasking rule for AGE:")
    profile.set_masking_rule(PIIType.AGE, NoMasking())
    print(f"      Rule-applied (profile['age']):                     {profile['age']}")

    print(f"\n  [8] __contains__:")
    print(f"      'email' in profile: {'email' in profile}")
    print(f"      'address' in profile: {'address' in profile}")

    print(f"\n  [9] Iterating over profile fields (__iter__):")
    for key in profile:
        print(f"      - {key}: {profile[key]}")


    # ─────────────────────────────────────────────────────────────────
    # Case 4: IT Audit / Elevated Access
    # ─────────────────────────────────────────────────────────────────
    print("\n[Case 4] IT Audit (Context Manager & Mixin)")
    
    print("  [11] Testing unauthorized session access (RBAC Simulation):")
    try:
        with UnmaskedSession(profile, "Intern_Lee", "Testing") as s:
            pass
    except PIIError as e:
        print(f"       Caught via PIIError: [{type(e).__name__}] {e}")

    print("\n  [12] Authorized Access via __enter__ / __exit__:")
    with UnmaskedSession(profile, "Auditor_Kim", "Annual Audit") as session:
        print(f"       Raw name: {session.get_raw('name')}")
        print(f"       Raw SSN:  {session.get_raw('ssn')}")

    print("\n  [13] Audit Trail (get_audit_trail):")
    for entry in profile.get_audit_trail():
        print(f"       {{'timestamp': '{entry['timestamp']}', 'action': '{entry['action']}', 'field': '{entry['field']}', 'accessor': '{entry['accessor']}', 'reason': '{entry['reason']}'}}")


    # ─────────────────────────────────────────────────────────────────
    # Case 5: Data Integrity & Retention Enforcement
    # ─────────────────────────────────────────────────────────────────
    print("\n[Case 5] Integrity & Retention (Exceptions & Static Methods)")
    
    print(f"  [14] PIIField.validate_format() (@staticmethod):")
    print(f"       Phone '010-1234-5678': {PIIField.validate_format(PIIType.PHONE, '010-1234-5678')}")
    print(f"       Phone '12345':         {PIIField.validate_format(PIIType.PHONE, '12345')}")

    print(f"\n  [15] @property setter demonstration:")
    print(f"       Default sensitivity: {profile._fields['name'].sensitivity}") # type: ignore
    profile._fields['name'].sensitivity = SensitivityLevel.CRITICAL # type: ignore
    print(f"       After setter:        {profile._fields['name'].sensitivity}") # type: ignore
    try:
        profile._fields['name'].sensitivity = "INVALID" # type: ignore
    except PIIError as e:
        print(f"       Caught via PIIError: [{type(e).__name__}] {e}")

    print(f"\n  [16] Testing expired data access:")
    expired_lifecycle = DataLifecycle(datetime(2020, 1, 1), retention_days=30)
    expired_profile = SecureUserProfile(fields, expired_lifecycle, masking_rules)
    try:
        _ = expired_profile["name"]
    except PIIError as e:
        print(f"       Caught via PIIError: [{type(e).__name__}] {e}")

    print("\n======================================================================")


if __name__ == "__main__":
    main()
