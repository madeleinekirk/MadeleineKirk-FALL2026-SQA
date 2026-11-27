import logging


def giveMeLoggingObject():
    format_str = "%(asctime)s %(levelname)s %(module)s.%(funcName)s: %(message)s"
    logging.basicConfig(format=format_str, datefmt="%Y-%m-%d %H:%M:%S %z",
                        filename="forensics.log", level=logging.INFO)
    return logging.getLogger("slikube")
