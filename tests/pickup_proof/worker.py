"""Synthetic client with no model: the worker, and the lead in the isolation proof."""

import socket
import sys

from common import Channel, client_handlers, run_commands


def main():
    control, broker = int(sys.argv[1]), sys.argv[2]
    channel = Channel(socket.socket(fileno=control))
    run_commands(channel, client_handlers(broker))


if __name__ == "__main__":
    main()
