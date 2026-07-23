import os

import hashlib

from datetime import datetime, timezone



# ---------------------------------------------------------------------------

# Helpers

# ---------------------------------------------------------------------------





def file_path_hash(path: str) -> str:



    return hashlib.sha256(path.encode()).hexdigest()





def now_utc():



    return datetime.now(timezone.utc)





def safe_filename(filename: str) -> str:



    """Strip path traversal, keep only the basename."""



    return os.path.basename(filename).replace("..", "").strip()
