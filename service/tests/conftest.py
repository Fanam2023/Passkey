import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# The login-page tests use their own login application, never the real one.
os.environ["PASSKEYHUB_LOGIN_APP_KEY"] = "pkh-test-login"
