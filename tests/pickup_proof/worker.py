"""Synthetic client with no model: the worker, and the lead in the isolation proof."""

import socket
import sys

from common import Channel, client_handlers, run_commands


def main():
    control, broker = int(sys.argv[1]), sys.argv[2]
    channel = Channel(socket.socket(fileno=control))

    def ask_inbox():
        channel.send({"ask": "inbox"})
        return channel.receive(30)["answer"]

    run_commands(channel, {**client_handlers(broker), "ask_inbox": ask_inbox})


if __name__ == "__main__":
    main()
