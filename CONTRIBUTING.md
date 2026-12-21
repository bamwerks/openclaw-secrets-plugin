# Contributing

Thanks for your interest in contributing.

## Sign your work (DCO)

Every commit in a pull request must be signed off under the Developer Certificate of Origin (DCO) 1.1. By signing off, you certify the following:

```
Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

To sign off, add a line like this at the end of each commit message, using your real name and an email address you can be reached at:

```
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` adds it for you. To sign off commits you have already made on your branch, run `git rebase --signoff origin/main` and then `git push --force-with-lease`.

A DCO check runs on every pull request and fails if any non-merge commit has no `Signed-off-by` line.

Pull requests opened by the maintainer's account, which include the AI agent PRs, and by Dependabot skip this check. Instead of a sign-off, the maintainer reviews those changes before merging them.

## License

By contributing, you agree that your contribution is licensed under the Apache License, Version 2.0, the license of this repository (see [LICENSE](LICENSE)).

## AI-generated contributions

AI-assisted contributions are welcome. The person who signs off is responsible for having reviewed the change and having the right to submit it under the DCO.
