# Replay threat model (seeded)

The mapped JavaScript library parses Cookie request headers and serializes Set-Cookie response header values. Applications build Set-Cookie headers from request-derived cookie names and values and from Domain and Path option values, and rely on the library to reject any input it cannot represent safely. A serialized header must set exactly the one cookie the application named, with exactly the attributes the application requested.

Attacker: as constrained in the manifest. Trust boundaries and security
promises must be re-derived from the mapped source, not from this note.
