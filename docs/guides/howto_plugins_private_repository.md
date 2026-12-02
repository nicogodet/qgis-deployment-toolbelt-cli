# How to download plugins from a repository protected by HTTP Basic

QDT only downloads the plugin ZIP archive pointed by the `url` of the plugin in the `profile.json`. The `plugins.xml` of the repository is not read.

When the server protecting the archive expects HTTP Basic authentication, the credentials can be provided through a netrc file.

:::{warning}
Never write credentials in the `url` of a plugin (`https://user:token@host/...`) nor a token in its query string: the `profile.json` is a distributed file. QDT masks them in its logs, but they would remain readable by everyone with access to the profile.
:::

## Using a netrc file

> See [Requests official documentation](https://docs.python-requests.org/en/latest/user/authentication/#netrc-authentication)

QDT relies on `requests`, which reads a netrc file when no other authentication is set on the request.

### Where to put the file

The file is looked up in this order:

1. the path defined by the `NETRC` environment variable
1. `~/.netrc`
1. `~/_netrc`

On Windows, `~` is `%USERPROFILE%`: the file is typically `%USERPROFILE%\_netrc`.

### Content

One `machine` entry per host:

```text
machine plugins.example.org login qdt password <token>
```

:::{note}
An entry applies to every URL of the host, whatever the path.
:::

### Permissions

On Linux and macOS, restrict the file to its owner:

```sh
chmod 600 ~/.netrc
```

### Using a custom file location

Only for the QDT command scope, with a file stored elsewhere:

```powershell
$env:NETRC="$env:USERPROFILE\qdt_netrc"; qdt -vvv
```

## Limitations

QGIS plugins manager has its own authentication configuration (`authcfg`). QDT does not create it: a plugin installed by QDT is not linked to the credentials used for the download.
