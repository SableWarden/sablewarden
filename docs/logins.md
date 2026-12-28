# Which refused logins are counted

*[Polska wersja](pl/logins.md)*

SableWarden cannot know whether a password was right. It reads the answer of your application.

A `POST` with status 401 always counts. If the request has a password field, these count too:

| Answer of the application | Condition |
|---|---|
| Status 400, 403, 422 or 429 | none |
| Redirect back to the login form, or to an address with `error` or `failed` | without an error in the address, only from a path such as `/login` or `/session` |
| Status 200 with HTML that has a password field again | only on a path such as `/login` or `/session` |
| Status 200 with JSON that says no, for example `"success": false`, `"error": "..."` or `"message": "Invalid credentials"` | the answer has at most 64 KB |

20 of them in an hour are reported. They never block anyone by themselves.

## What is not counted

* Forms where a password is chosen: paths with `register`, `signup`, `join`, `reset`, `forgot`, `recover` or `change`.
* An application that answers a right and a wrong password in the same way, for example a redirect to the start page. Joomla does this in its admin panel.
* Passwords in XML, such as WordPress `xmlrpc.php`. Turn that file off if you do not use it.
* Answers compressed with Brotli or Zstandard, when the status is 200.
* HTML that is shown again without a password field, or by JavaScript.

If your application is on this list, let it answer a wrong password with status 401.

## Privacy

The request and the first 64 KB of the answer are checked in memory. No password and no answer is written to a file.
