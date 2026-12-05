# Security

## Reporting a vulnerability

Email **security@abstract.security**. Please do not open a public issue for a vulnerability.

## What this repository holds

Deployment templates, portal forms, scripts and guides. It never holds a credential, a tenant id or a customer value:
every publish from the source repository runs content gates that refuse private keys, storage and Event Hubs keys, bearer
and cloud access tokens, local paths, internal hosts, tenant and subscription ids written as values, and restricted names,
and it refuses lab capture folders by path.

## Before you deploy

- Each template's README lists the permissions it needs, everything it creates and what it never touches. Read it first.
- Deploy from a release tag (`release-<UTC time>-<source commit>`) when you need the exact files you reviewed.
- Keep your own parameter files out of version control; `*.parameters.json` you fill in hold your names and ids.
