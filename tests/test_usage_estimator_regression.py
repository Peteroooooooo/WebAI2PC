from cosmos_mcp.core.usage_tracker import estimate_payload_size_and_tokens, estimate_tokens


def test_media_counted_once_and_plain_text_not_collapsed():
    blob = "Q" * 4096
    image = {"images": [blob]}
    clean = {"images": ["<media>"]}
    assert estimate_payload_size_and_tokens(image)[1] == estimate_payload_size_and_tokens(clean)[1] + 258
    text = {"stdout": blob, "content_blocks": ["ordinary text " * 20]}
    assert estimate_payload_size_and_tokens(text) == estimate_payload_size_and_tokens(text, strip_media=False)


def test_long_decimal_not_mistaken_for_hex():
    assert estimate_tokens("1234567890123456") == 16
    assert estimate_tokens("1234567890abcdef") < 16


def test_long_payload_samples_middle_too():
    parts = ["abc " * 10000, "中" * 60000, "def " * 5000]
    expected = sum(estimate_tokens(part) for part in parts)
    assert abs(estimate_tokens("".join(parts)) - expected) < expected * 0.01
