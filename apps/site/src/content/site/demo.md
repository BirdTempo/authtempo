---
title: Demo
description: Try each sign-in method of authtempo on test data. Each sandbox is yours alone, and it is deleted after 60 minutes.
page: /demo/
---

The demo runs authtempo with each sign-in method on, on test data.

Each visitor gets a sandbox of their own, with its own store, secret, and mailbox.

Do not use a real password.

## What the demo shows

## What the demo does not show

## The limits

The demo stores no IP address. It stores a keyed hash of the address to count the visits of each visitor. For an IPv6 address, it also stores a keyed hash of the network.

It deletes the hash after one hour. Cloudflare can restore a deleted row for 30 days. That row has the hash and not the address.
