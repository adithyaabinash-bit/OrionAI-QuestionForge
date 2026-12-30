from datetime import timedelta, datetime, timezone
from jose import jwt
import pytest
from unittest.mock import patch

from app.core.auth import create_access_token, verify_password, get_password_hash
from app.schemas import UserCreate


def test_get_password_hash():
    password = "testpassword"
    hashed = get_password_hash(password)
    assert hashed != password
    assert verify_password(password, hashed) is True


def test_verify_password_incorrect():
    password = "testpassword"
    hashed = get_password_hash(password)
    assert verify_password("wrongpassword", hashed) is False


@patch("app.core.auth.settings")
@patch("app.core.auth.datetime")
def test_create_access_token(mock_datetime, mock_settings):
    # Setup mocks
    mock_settings.SECRET_KEY = "test_secret_key"
    mock_settings.ALGORITHM = "HS256"
    mock_settings.ACCESS_TOKEN_EXPIRE_MINUTES = 30

    mock_now = datetime.now(timezone.utc)
    mock_datetime.now.return_value = mock_now

    # Run
    subject = "test@example.com"
    token = create_access_token(subject)

    # Verify
    decoded = jwt.decode(
        token, mock_settings.SECRET_KEY, algorithms=[mock_settings.ALGORITHM]
    )
    assert decoded["sub"] == subject

    # Expected expiration is mock_now + 30 minutes
    expected_exp = int((mock_now + timedelta(minutes=30)).timestamp())
    assert decoded["exp"] == expected_exp


@patch("app.core.auth.settings")
@patch("app.core.auth.datetime")
def test_create_access_token_expires_delta(mock_datetime, mock_settings):
    # Setup mocks
    mock_settings.SECRET_KEY = "test_secret_key"
    mock_settings.ALGORITHM = "HS256"

    mock_now = datetime.now(timezone.utc)
    mock_datetime.now.return_value = mock_now

    # Run
    subject = "test2@example.com"
    expires_delta = timedelta(minutes=15)
    token = create_access_token(subject, expires_delta=expires_delta)

    # Verify
    decoded = jwt.decode(
        token, mock_settings.SECRET_KEY, algorithms=[mock_settings.ALGORITHM]
    )
    assert decoded["sub"] == subject

    # Expected expiration is mock_now + 15 minutes
    expected_exp = int((mock_now + timedelta(minutes=15)).timestamp())
    assert decoded["exp"] == expected_exp


def test_verify_password_correct():
    password = "correcthorsebatterystaple"
    hashed = get_password_hash(password)
    assert verify_password(password, hashed) is True


def test_verify_password_invalid_hash():
    password = "testpassword"
    with pytest.raises(ValueError):
        verify_password(password, "")


def test_verify_password_empty_password():
    password = ""
    hashed = get_password_hash("testpassword")
    assert verify_password(password, hashed) is False


def test_verify_password_empty_both():
    with pytest.raises(ValueError):
        verify_password("", "")


def test_get_password_hash_empty_string():
    password = ""
    hashed = get_password_hash(password)
    assert hashed != password
    assert verify_password(password, hashed) is True


def test_get_password_hash_long_password():
    # bcrypt has a 72-byte limit
    password = "a" * 72
    hashed = get_password_hash(password)
    assert verify_password(password, hashed) is True

    with pytest.raises(ValueError, match="72 UTF-8 bytes"):
        get_password_hash("a" * 73)


def test_get_password_hash_unicode():
    password = "pásswörd_123_🔥"
    hashed = get_password_hash(password)
    assert hashed != password
    assert verify_password(password, hashed) is True


def test_get_password_hash_special_chars():
    password = "!@#$%^&*()_+=-[]{};':\",./<>?`~"
    hashed = get_password_hash(password)
    assert hashed != password
    assert verify_password(password, hashed) is True


def test_verify_password_malformed_hash():
    password = "testpassword"
    with pytest.raises(ValueError):
        verify_password(password, "not_a_valid_hash")


def test_verify_password_none_inputs():
    # Passlib verify returns False or raises TypeError depending on input.
    # verify(None, hash) raises TypeError
    with pytest.raises(TypeError):
        verify_password(
            None, "$2b$12$jZzaDFhvoDtIVdSHemwb4..TSc6oBJWV9cDZ7BhwpjcAr10hDNw72"
        )

    # verify("pass", None) returns False gracefully
    assert verify_password("testpassword", None) is False


def test_verify_password_long_password_mismatch():
    password = "a" * 72
    hashed = get_password_hash(password)
    assert verify_password(password, hashed) is True

    different_password = "b" + ("a" * 71)
    assert verify_password(different_password, hashed) is False


def test_verify_password_rejects_over_bcrypt_byte_limit():
    hashed = get_password_hash("a" * 72)
    assert verify_password("a" * 72 + "suffix", hashed) is False


def test_password_byte_limit_applies_to_unicode():
    hashed = get_password_hash("é" * 36)
    assert verify_password("é" * 36, hashed) is True
    assert verify_password("é" * 37, hashed) is False


def test_user_create_rejects_password_over_bcrypt_byte_limit():
    with pytest.raises(ValueError, match="72 UTF-8 bytes"):
        UserCreate(email="test@example.com", full_name="Test", password="é" * 37)
