# Contributing

Issues and small pull requests are welcome.

- Keep it standard library only, read-only, and network-free.
- Never add checks that help bypass a site's terms, robots.txt, login walls or rate limits. ApiIjaza exists to respect those signals.
- Add a unit test for every new check, and keep secret values out of findings, tests and logs. Use obviously fake values in tests.
- Run `python -m unittest -v` before opening a pull request, and describe the change, the test result, and any risk in the pull request body.
