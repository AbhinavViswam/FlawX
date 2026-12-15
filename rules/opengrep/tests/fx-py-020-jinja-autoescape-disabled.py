import jinja2
from jinja2 import Environment, FileSystemLoader, select_autoescape

# ruleid: fx-py-020-jinja-autoescape-disabled
env_a = Environment(loader=FileSystemLoader("templates"))

# ruleid: fx-py-020-jinja-autoescape-disabled
env_b = jinja2.Environment(autoescape=False)

# ok: fx-py-020-jinja-autoescape-disabled
env_c = Environment(loader=FileSystemLoader("templates"), autoescape=select_autoescape())

# ok: fx-py-020-jinja-autoescape-disabled
env_d = jinja2.Environment(autoescape=True)
