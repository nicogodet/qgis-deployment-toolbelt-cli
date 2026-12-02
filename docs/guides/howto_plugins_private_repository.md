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

With a file stored elsewhere, on Linux or macOS, for the QDT command only:

```sh
NETRC=~/qdt_netrc qdt -vvv
```

On Windows PowerShell, the variable is set for the current session: it stays set for every later command in that window and takes precedence over `~/_netrc` for any tool reading netrc.

```powershell
$env:NETRC="$env:USERPROFILE\qdt_netrc"; qdt -vvv
```

To undo it:

```powershell
Remove-Item Env:NETRC
```

## Limitations

QGIS plugins manager has its own authentication configuration (`authcfg`). QDT does not create it: a plugin installed by QDT is not linked to the credentials used for the download.
