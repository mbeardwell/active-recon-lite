"""
main.py
Entrypoint.
"""

from controller import Controller

if __name__ == "__main__":
    c: Controller = Controller()
    c.run()
