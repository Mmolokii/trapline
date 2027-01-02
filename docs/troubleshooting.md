# Troubleshooting

Start with these two. `status` says whether this Mac is protected, and `doctor` says what is wrong and how to fix it:

```bash
trapline status
```

```bash
sudo '/Library/Application Support/Trapline/bin/trapline' doctor
```

The long path is the installed program. Use it for `doctor`: checking the decoys opens them, and the daemon only knows its own build. `doctor` from another build leaves the decoys out.

## NOT PROTECTED: Full Disk Access is missing

macOS shows file activity only to programs you allow.

1. Open **System Settings > Privacy & Security > Full Disk Access**.
2. Click **+**, press Command-Shift-G, and enter `/Library/Application Support/Trapline/bin/trapline`.
3. Switch it on.
4. Restart the daemon:

```bash
sudo launchctl kickstart -k system/io.github.mmolokii.trapline.daemon
```

Only that program needs the access. `eslogger`, which it starts, doesn't.

### It worked until I updated Trapline

macOS ties the access to the exact build, as long as Trapline isn't signed with a developer certificate (planned for M7). After an update **the switch can still be on and do nothing**. Select `trapline` in the list, remove it with **-**, and add it again as above. Switching it off and on may not be enough.

`doctor` tells you when this is the reason.

### I started `trapline daemon` by hand

Then the access belongs to the app you started it from, such as Terminal.

## File events

`doctor` shows this under "file events", with what `eslogger` said.

| It says | Meaning | What to do |
|---|---|---|
| `failed`, and Full Disk Access is missing | See above | See above |
| `degraded: … event(s) lost` | macOS had more events than `eslogger` could pass on. A touched decoy may have gone unnoticed | It clears after a minute without losses. If it keeps coming back, find what uses the disk so heavily |
| `degraded: … line(s) dropped` | `eslogger` wrote something this version of Trapline can't read, usually after a macOS update | Look for a newer Trapline, or [report it](https://github.com/Mmolokii/trapline/issues) with that line |
| `degraded`, and `eslogger` exited | Something ended `eslogger`. Trapline starts it again, waiting longer each time, up to 30 seconds | Wait, then run `doctor` again |

## The daemon doesn't run

Its log says why:

```bash
sudo tail -n 20 /Library/Logs/Trapline/daemon.log
```

It starts a new file at 10 MB. The 5 older ones are `daemon.log.1` (the newest) to `daemon.log.5`.

- **A mistake in `config.yaml`** names the key or the line. Correct it, or remove the file to use the defaults. See [configuration.md](configuration.md).
- **"not safe to trust"**: someone other than root could change the file. Make sure you know what is in it, then: `sudo chown root:wheel` and `sudo chmod 644` on it.
- **"another Trapline daemon is running"**: one was started by hand. Stop that one.

## A program I trust was frozen

A frozen app stays open but doesn't react. See what happened, and note the incident:

```bash
sudo trapline logs --since 1h
```

**Is it really a mistake?** You may have opened a decoy yourself: three are in `~/Downloads` (`Chrome Passwords.csv`, `github-recovery-codes.txt` and `Passwords.kdbx`), where opening one only raises an alert. Apart from that, nothing on your Mac has a reason to open a decoy, except programs that read everything: backups, antivirus, search, sync tools and disk analysers. If a program you just downloaded did it, assume the worst: leave it frozen or kill it, and don't type passwords.

**To get the program back**, resume the incident. Its ID is in the log's second column. The program carries on where it was stopped:

```bash
sudo trapline resume <incident>
```

**To end it instead**, which loses what wasn't saved in it:

```bash
sudo trapline kill <incident>
```

If a parent of the program was already frozen for an earlier incident, it stays frozen until you resume that one. After the daemon has restarted, `kill` only reaches programs that are still frozen.

Both need `sudo`, so that malware can't resume itself. Don't try `kill -CONT`: it counts as tampering, so Trapline freezes the process again, and possibly the one that sent it.

**To keep it from happening again**, there is no `trapline allow` yet ([#33](https://github.com/Mmolokii/trapline/issues/33)). For now you can:

- stay in `learning` mode, which freezes only programs that are unsigned or not notarized by Apple;
- leave out the kind of decoy it opened, with `baits.categories` in [config.yaml](configuration.md), then remove and plant the decoys again;
- exclude the decoys in that program's own settings, if it is a backup or sync tool. `sudo trapline baits list` shows where they are.

Please also [report it](https://github.com/Mmolokii/trapline/issues) if the program is a common one.

## Decoys

- **One wasn't planted.** `sudo trapline baits plant` says why for each. Trapline never writes over a file, nor for an app you have installed, nor into a folder that others can write to.
- **"macOS protects this app's data folder"**: run the command from a terminal that has Full Disk Access.
- **One is missing or modified.** Something changed it; `sudo trapline logs` may say what. To start fresh, run `sudo trapline baits remove` and then `sudo trapline baits plant`.

## "Trapline is NOT protecting this Mac" appeared

For at least a minute, a touch of a decoy would have gone unnoticed. The notification gives the reason; `trapline doctor` says how to fix it. You get one notification, not repeated ones, and another when protection has been back for a minute. After a restart of the Mac or a new `sudo trapline install`, it tells you again only if something is still wrong.

## No alerts appear

`trapline status` says whether alerts reach the screen. If it says **no agent is connected**, log out and in again, or run `sudo trapline install` once more.

If it says they are shown and you see none, macOS may be hiding them: in System Settings › Notifications, look for **Script Editor**, the name under which these notifications appear, and turn off any Focus. `sudo trapline logs` always has every alert.

## Starting over

This stops the daemon and the agent, and removes the decoys, the configuration and the program. It keeps the logs unless you add `--purge`:

```bash
sudo trapline uninstall
```

Processes that are frozen stay frozen until you end them or restart the Mac.
