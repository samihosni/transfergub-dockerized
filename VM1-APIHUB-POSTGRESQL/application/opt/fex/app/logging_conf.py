import structlog



# ---------------------------------------------------------------------------

# Logging

# ---------------------------------------------------------------------------



structlog.configure(



    processors=[



        structlog.processors.TimeStamper(fmt="iso"),



        structlog.processors.JSONRenderer(),



    ]



)



log = structlog.get_logger()
