import logging

log = logging.getLogger(__name__)


def a(username, password):
    # ruleid: fx-py-048-sensitive-data-logged
    log.info("login attempt %s %s", username, password)


def b(user):
    # ruleid: fx-py-048-sensitive-data-logged
    logging.debug(f"issued token {user.token}")


def c(api_key):
    # ruleid: fx-py-048-sensitive-data-logged
    print("using key", api_key)


def ok_a(username):
    # ok: fx-py-048-sensitive-data-logged
    log.info("Password reset email sent to %s", username)


def ok_b(user):
    # ok: fx-py-048-sensitive-data-logged
    log.info("login ok for %s", user.id)
