import os

# In production, set FLASK_SECRET_KEY env var instead
SECRET_KEY = os.environ.get('FLASK_SECRET_KEY')
