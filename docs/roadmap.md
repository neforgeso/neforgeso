---
title: Roadmap
nav_order: 5
---

# Roadmap

The steps towards the library described in the [design](design.md). Why it is needed is in the
[whitepaper](https://github.com/neforgeso/whitepaper).

There are no dates. Each step begins only when the one before it has shown what it was meant to show.

1. **Ask first.** Talk to LOCKSS, Kiwix and Freenet: what have they learned, and where can the systems work together? Get legal
   advice on what operators and publishers are liable for.
2. **One box.** Begun: `nefo` keeps, copies, mends and shows works on one device and a stick. The aim is the first version of the node, a hundred books in the public domain, a catalogue and the reader on a single machine and on a stick – without
   the internet. A school or a village library could already use it.
3. **The pilot.** Ten nodes, as described below.
4. **The first rebuild.** The yearly test from the [design](design.md#11-rebuild-instead-of-never-fail), with the works of the pilot, carried out by people who did not
   build it.
5. **Opening.** Further catalogues and operators, the agreement for official operators.
6. **Independent review.** Before it, neforgeso is not recommended to people in danger.
7. **Other media.** Sound, images and film, once there are operators with enough space.
8. **On more than one pair of shoulders.** A second, independent implementation of the protocol, and the foundation.

## The pilot

| Part | In the pilot |
|---|---|
| **Works** | 1,000 books in the public domain as text, 100 of them also as a scan |
| **Nodes** | 10, each with a different operator, in 5 countries |
| **Copies** | 7 of every text, 5 at least; 5 of every scan, 3 at least |
| **Log** | seven witnesses, five signatures needed |
| **Delivery** | HTTPS, peer-to-peer, through a gateway, directly through routers, in a private network, Tor, and a stick |

It needs little space. At 0.43 MB per text (the mean of sixty books) and 79 MB per scan (one measured book) all copies together take about 43 GB, less
than 5 GB per node. The pilot does not test size, but whether the network looks after itself.

It has passed when all of this has been shown:

1. After any four nodes fail at once, every text can still be read; after any two, every scan. Then the missing copies are
   made again without anyone assigning them.
2. Copies damaged on purpose are found and repaired.
3. One operator gives notice, another refuses a work: in both cases a replacement is in place, after a notice before it ends.
4. Search and reading go on after the domain and the first server of the catalogue are lost.
5. The same collection works from a stick, without the internet. With HTTPS blocked, the nodes go on peer-to-peer, and the other way
   round; nodes behind home routers take part in both cases. Two of them find a direct way,
   and two others work in a private network. A silent node gets its shelves through Tor alone and never connects
   directly by itself.
6. The log goes on while two witnesses are missing, and a forged second state is noticed.

If a point fails, the result is published and the design is changed before the network grows. **OPEN:** who the ten operators and
the seven witnesses are. Finding them is likely to be harder than the software.
