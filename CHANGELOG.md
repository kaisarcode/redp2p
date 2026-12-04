# Changelog

## Version 0.3.0

REDP2P adds optional shared-secret authentication and improves TCP
bridge throughput and flow control.

- Authenticate protected peer enrollment and resume with CPace,
    without sending the shared secret to the index.
- Schedule runtime work from events and monotonic deadlines.
    Same-host TCP goodput improved 27.6% in the 60-second reverse
    test compared with ff15db70, with nearly unchanged CPU per MiB.
- Bound TCP bridge queues with read credit and protect reliable-stream
    datagrams from avoidable IP fragmentation.
- Upgrade to libnetl 1.4.1 and librstrm 1.2.1 for transport wakeups
    and faster stream feedback.
