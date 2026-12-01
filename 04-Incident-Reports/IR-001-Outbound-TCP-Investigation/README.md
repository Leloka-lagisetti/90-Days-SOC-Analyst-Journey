# IR-001: Outbound TCP Connection Investigation

## Overview

This investigation documents Windows endpoint process and outbound TCP connection review, with file signature and hash verification.

## Contents

- [Day 04 Investigation Report](./Day-04-Repeated-Outbound-TCP-Investigation.md)
- [Evidence](./Evidence/screenshots/)

## Confirmed Work Documented

- Reviewed outbound TCP connection investigation methodology.
- Identified and inspected the Microsoft Copilot executable.
- Verified its Authenticode signature as valid.
- Calculated its SHA256 hash.

## Assessment and Limitations

The signature result supports the publisher authenticity of the examined executable. Hash reputation was not independently validated. Additional process ancestry, destination and network behaviour correlation is required.

The scenario details in the report are distinguished from observations collected on the endpoint. No compromise or malicious activity was confirmed.

**Status:** Partially completed. Further behavioural validation remains pending.
