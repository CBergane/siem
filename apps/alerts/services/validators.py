"""
Webhook validation service.
"""
from urllib.parse import urlsplit


class WebhookValidator:
    """
    Service for validating webhook URLs.
    """
    
    # Allowed domains per channel type
    ALLOWED_DOMAINS = {
        'slack': ['hooks.slack.com'],
        'discord': ['discord.com', 'discordapp.com'],
        'webhook': [],  # Generic webhooks - any HTTPS
    }
    
    @staticmethod
    def validate_url(url: str, channel_type: str) -> tuple[bool, str]:
        """
        Validate webhook URL.
        
        Args:
            url: Webhook URL to validate
            channel_type: Type of channel (slack, discord, webhook)
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not url:
            return False, "Webhook URL is required"
        if not isinstance(url, str) or url != url.strip() or any(
            ord(char) < 32 or ord(char) == 127 or char == '\\' for char in url
        ):
            return False, "Invalid URL format"
        if channel_type not in WebhookValidator.ALLOWED_DOMAINS:
            return False, "Unsupported webhook provider"

        try:
            parsed = urlsplit(url)
            host, port = parsed.hostname, parsed.port
        except (ValueError, UnicodeError):
            return False, "Invalid URL format"
        if parsed.scheme != 'https':
            return False, "Webhook URL must use HTTPS"
        if (not host or not host.isascii() or host.endswith('.') or '%' in parsed.netloc
                or any(char.isspace() for char in parsed.netloc) or parsed.netloc.endswith(':')
                or parsed.username is not None or parsed.password is not None or parsed.fragment):
            return False, "Invalid URL domain"
        allowed = WebhookValidator.ALLOWED_DOMAINS[channel_type]
        if allowed and (host not in allowed or port not in (None, 443)):
            return False, "Invalid provider host or HTTPS port"

        return True, ""
    
    @staticmethod
    def validate_email(email: str) -> tuple[bool, str]:
        """
        Validate email address.
        
        Args:
            email: Email address to validate
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        import re
        
        if not email:
            return False, "Email address is required"
        
        # Basic email regex
        email_regex = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        
        if not re.match(email_regex, email):
            return False, "Invalid email format"
        
        return True, ""
    
    @staticmethod
    def validate_email_list(emails: list) -> tuple[bool, str]:
        """
        Validate list of email addresses.
        
        Args:
            emails: List of email addresses
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not emails:
            return False, "At least one email address is required"
        
        for email in emails:
            is_valid, error = WebhookValidator.validate_email(email)
            if not is_valid:
                return False, f"{email}: {error}"
        
        return True, ""
