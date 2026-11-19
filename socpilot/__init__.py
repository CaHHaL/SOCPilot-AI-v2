"""SOCPilot AI."""
import os

# Keep transformers on the PyTorch backend. A stray TensorFlow/Keras 3 install
# otherwise makes `sentence_transformers` fail to import.
os.environ.setdefault("USE_TF", "0")
os.environ.setdefault("TRANSFORMERS_NO_TF", "1")
os.environ.setdefault("ANONYMIZED_TELEMETRY", "False")
