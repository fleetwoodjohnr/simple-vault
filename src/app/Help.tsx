// The built-in guide, and the short setup after the first vault is made.

import { useState } from 'react'
import { api } from '../lib/ipc'
import { Btn, Modal, cx, inputCls } from '../ui'
import { Row } from './shared'
import { allCommands, formatShortcut, shortcutFor } from './commands'
import { mutate, run, set, toast, useApp, type Page } from './store'

const close = () => set({ dialog: null })

const TOPICS = {
  start: {
    title: 'Getting started',
    text: [
      'A vault is an encrypted folder on this computer. Everything in it is locked with your master password, and optionally a keyfile. Nothing is stored anywhere else unless you put it there.',
      'Choose a long master password you do not use anywhere else. Nobody, including the makers of Simple Vault, can reset it.',
      'Search and run commands from anywhere with the search button at the top of the sidebar.',
    ],
  },
  records: {
    title: 'Passwords and records',
    text: [
      'New makes a record (Ctrl+N). A new login starts with a generated password, so a title, a username and Ctrl+Enter are enough; Settings can turn this off. Choose its type, add your own fields, and mark sensitive ones as hidden. Replaced passwords are kept in the record history.',
      'Select a record and press Ctrl+C to copy its password, or Ctrl+Shift+C for its username. The arrow keys move between records. The key and person buttons on a row do the same.',
      'Copying a secret clears the clipboard after the time set in Settings. A clipboard manager may still keep a copy.',
      'Authentication codes: paste the setup key or otpauth:// address into a one-time code field, or read it from a picture of the QR code.',
      'Deleted records go to Trash, where they can be restored until the trash is emptied.',
    ],
  },
  files: {
    title: 'Files and folders',
    text: [
      'Added files are copied into the vault and encrypted. Your originals are left where they are: delete them yourself if only the encrypted copy should remain. On SSDs and synced folders a deleted file may still be recoverable.',
      'Previews are decrypted in memory. Exporting writes ordinary, unencrypted files.',
    ],
  },
  packages: {
    title: 'Encrypted packages',
    text: [
      'A package (.svpack, or .svfile for one file) is a single password-protected copy you can send or carry. It does not need your vault.',
      'The recipient opens it with Simple Vault or the free Simple Vault Reader, from the same download page. File names are not visible without the password.',
      'Send the password by a different route than the package. A package cannot be taken back once someone has it.',
    ],
  },
  backups: {
    title: 'Backups and restore',
    text: [
      'A vault is only as safe as its copies. Back up to another drive, from Vaults or the Security Center.',
      'A full backup is one file. An incremental backup is a folder that gains only what changed and keeps earlier states.',
      'A backup opens with the password the vault had when the backup was made. Restore always makes a new folder and checks everything first.',
    ],
  },
  sync: {
    title: 'Using a vault on two computers',
    text: [
      'Put the vault folder somewhere another program already synchronises, or set up Sync in the Security Center with a WebDAV or S3 address (experimental).',
      'With Sync, press "Sync now" before and after working. On the other computer, choose "Download a synced vault" on the Vaults page.',
      'Changes made on both sides are kept; a record changed twice appears with a "conflicting copy". Sync is not a backup: keep one as well.',
    ],
  },
  browser: {
    title: 'Browser extension',
    text: [
      'Turn on Browser integration in Settings and follow the steps it shows for your browser: for Chrome, Brave and Edge it puts the extension in a folder the browser can load, and Firefox installs a copy signed by Mozilla. Then press Connect in the extension. Click a login field to see the logins saved for that site, and click one to fill it in; after you sign in with a new password, the page offers to save it. To have it work with the window closed, turn on Start in the background when you log in. Experimental.',
      'Click the Simple Vault button on a login page to fill it, fill a one-time code, make a new password or save what you typed.',
      'It offers a login only on the site it was saved for. A warning about a lookalike address means the page is a different site: do not type your password there.',
    ],
  },
  drive: {
    title: 'Open files as a drive',
    text: [
      'On the Files or Folders page, press Open as a drive to see the vault in your file manager. Linux only; install fuse3 if the button is missing.',
      'It opens read-only unless you choose to allow saving. With saving allowed, a saved file becomes a new version and deleted files go to the vault’s Trash. A file manager’s own “Move to Trash” is refused, so choose to delete.',
      'Some editors save by renaming the old file aside and writing a new one. The new file then starts a fresh history, and the old one, with its versions, is in the Trash.',
      'A file being saved is held in memory until the program closes it, so files over 256 MB cannot be written this way: add those with Add files. Locking discards anything not yet saved.',
      'The drive shows the files as they were when you opened it, plus what is done on the drive itself. If a file is changed in the app or by sync meanwhile, saving it from the drive puts the drive’s version on top; the other stays in its history.',
      'Saving counts as using the vault and puts off the automatic lock. Only reading does not.',
      'Closing the drive, locking, sleep and screen lock remove it, even while a program has a file open. Reading from it does not delay the automatic lock.',
      'Programs that open these files may keep copies, such as thumbnails, caches and recent-file lists, which closing the drive does not remove.',
    ],
  },
  recovery: {
    title: 'Recovery key',
    text: [
      'The recovery key opens a vault when the password is forgotten. Print it and keep it away from the computer.',
      'Test it from the Security Center. Making a new key cancels the old one.',
      'Without the password and without the recovery key the data cannot be recovered by anyone.',
    ],
  },
  security: {
    title: 'What is and is not protected',
    text: [
      'Locked vaults, packages and backups are unreadable without the password or recovery key. Someone who copies them can still try to guess the password, as fast as their hardware allows: length is your protection.',
      'While a vault is unlocked, software running as you, or someone at your keyboard, can see what you can see. Lock when you step away.',
      'Simple Vault has not had an independent security audit.',
    ],
  },
  import: {
    title: 'Import and export',
    text: [
      'Export from your old password manager, then use Import. A preview shows what will be added and which records you already have. Fields with no matching place are kept as custom fields.',
      'Most exports are not encrypted. Delete the file after importing.',
      'Export offers encrypted formats first. Plain JSON and CSV files contain your passwords in the clear.',
    ],
  },
  cli: {
    title: 'Command line',
    text: [
      'simple-vault-cli, included in the portable downloads, can create and open vaults, make and open packages, back up, restore and generate passwords. Run it with --help.',
      'It asks for passwords at a hidden prompt. It never takes them as arguments.',
    ],
  },
}

export type Topic = keyof typeof TOPICS

/** The topic the help button on each page opens. */
export function topicFor(page: Page): Topic {
  if (page === 'files' || page === 'folders') return 'files'
  if (page === 'encrypt') return 'packages'
  if (page === 'vaults') return 'backups'
  if (page === 'security') return 'security'
  if (page === 'dashboard' || page === 'settings') return 'start'
  return 'records'
}

export function Help({ topic: initial }: { topic: Topic }) {
  const [topic, setTopic] = useState<Topic | 'keys'>(initial)
  const entries: [Topic | 'keys', string][] = [...(Object.keys(TOPICS) as Topic[]).map((t): [Topic, string] => [t, TOPICS[t].title]), ['keys', 'Keyboard shortcuts']]
  return (
    <Modal open onOpenChange={close} title="Help" width={640}>
      <div className="flex gap-4 pb-2">
        <nav aria-label="Help topics" className="w-44 shrink-0">
          {entries.map(([id, title]) => (
            <button
              key={id}
              type="button"
              aria-current={topic === id ? 'page' : undefined}
              onClick={() => setTopic(id)}
              className={cx('block w-full rounded-lg px-2 py-1 text-left text-[12.5px]', topic === id ? 'bg-accent-soft font-medium text-accent-ink' : 'text-text-2 hover:bg-hover')}
            >
              {title}
            </button>
          ))}
        </nav>
        <article className="select-text min-h-64 flex-1 space-y-2 text-[13px] leading-relaxed">
          {topic === 'keys' ? (
            <ul>
              {allCommands()
                .filter((c) => shortcutFor(c.id))
                .map((c) => (
                  <li key={c.id} className="flex justify-between gap-4 py-0.5">
                    <span>{c.label}</span>
                    <kbd className="text-text-3">{formatShortcut(shortcutFor(c.id))}</kbd>
                  </li>
                ))}
            </ul>
          ) : (
            TOPICS[topic].text.map((p) => <p key={p}>{p}</p>)
          )}
        </article>
      </div>
    </Modal>
  )
}

export function Setup() {
  const vault = useApp((s) => s.vault)!
  const overview = useApp((s) => s.overview)
  const [step, setStep] = useState(0)
  const [folder, setFolder] = useState('')

  const chooseBackups = () =>
    run(async () => {
      const picked = await api.pick('folder', 'Folder for automatic backups')
      if (!picked) return
      await mutate(() => api.backupPlanSet(vault, picked.token, 24, 10))
      setFolder(picked.paths[0])
      toast('Daily backups are on', 'success')
    })
  const lockAfter = (minutes: number) => overview && mutate(() => api.vaultSetSettings(vault, { ...overview.settings, auto_lock_minutes: minutes }, null))

  const steps = [
    {
      title: 'Keep a second copy',
      body: (
        <Row title="Back up every day" hint={folder || 'Choose a folder, ideally on another drive. Backups run while the vault is unlocked and stay encrypted.'}>
          <Btn onClick={chooseBackups}>Choose folder…</Btn>
        </Row>
      ),
    },
    {
      title: 'Lock when you walk away',
      body: (
        <Row title="Lock after idle minutes" hint="The vault also locks when the computer sleeps or the screen locks.">
          <select aria-label="Lock after idle minutes" className={cx(inputCls, '!w-28')} value={overview?.settings.auto_lock_minutes ?? 10} onChange={(e) => run(async () => void (await lockAfter(Number(e.target.value))))}>
            {[1, 5, 10, overview?.settings.auto_lock_minutes ?? 10]
              .filter((v, i, a) => a.indexOf(v) === i)
              .sort((a, b) => a - b)
              .map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
          </select>
        </Row>
      ),
    },
    {
      title: 'Bring your passwords',
      body: (
        <Row title="Import from another app" hint="Bitwarden, KeePass, 1Password, LastPass, Dashlane, browsers and CSV files.">
          <Btn onClick={() => set({ dialog: { kind: 'import' } })}>Import…</Btn>
        </Row>
      ),
    },
  ]
  const last = step === steps.length - 1
  return (
    <Modal
      open
      onOpenChange={close}
      title={steps[step].title}
      description={`Setup, step ${step + 1} of ${steps.length}. All of this can be changed later.`}
      footer={
        <>
          <Btn variant="ghost" onClick={close}>
            Skip setup
          </Btn>
          {step > 0 && <Btn onClick={() => setStep(step - 1)}>Back</Btn>}
          <Btn variant="primary" onClick={() => (last ? close() : setStep(step + 1))}>
            {last ? 'Finish' : 'Next'}
          </Btn>
        </>
      }
    >
      {steps[step].body}
    </Modal>
  )
}
