from securewatch.ingestion.log_parser import parse_line

def test_failed_login_detected():
    line = "Dec 01 14:05:00 macbook sshd[1234]: Failed password for root from 45.33.32.156 port 54321 ssh2"
    result = parse_line(line)
    assert result is not None
    assert result["event_type"] == "failed_login"
    assert result["source_ip"] == "45.33.32.156"
    assert result["username"] == "root"

def test_successful_login_detected():
    line = "Dec 01 14:06:00 macbook sshd[1234]: Accepted password for john from 192.168.1.1 port 52345 ssh2"
    result = parse_line(line)
    assert result is not None
    assert result["event_type"] == "successful_login"
    assert result["username"] == "john"

def test_priv_esc_detected():
    line = "Dec 01 14:10:00 macbook sudo[5678]: guest : TTY=ttys001 ; PWD=/home/guest ; USER=root ; COMMAND=/bin/bash"
    result = parse_line(line)
    assert result is not None
    assert result["event_type"] == "priv_esc"
    assert result["username"] == "guest"

def test_unrecognised_line_returns_none():
    line = "Dec 01 14:00:00 macbook kernel: Some random kernel message"
    result = parse_line(line)
    assert result is None
    
def test_failed_login_invalid_user_detected():
    line = "Dec 01 14:05:00 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.50 port 54321 ssh2"
    result = parse_line(line)
    assert result is not None
    assert result["event_type"] == "failed_login"
    assert result["source_ip"] == "203.0.113.50"
    assert result["username"] == "admin"