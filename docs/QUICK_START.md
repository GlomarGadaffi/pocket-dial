# Quick start

Your own phone system, in about five minutes. You need the box, its power cable, and two
cell phones or tablets. A computer is handy but not needed.

**These phones can't call 911 yet.** Keep a cell phone close by until you have finished
[Make 911 work](#make-911-work).

## 1. Get on the same network as the box

**If the box has a network cable:** plug it into your router, give it a minute, and use your
normal Wi-Fi.

**If the box has no cable:** it makes its own Wi-Fi. On your phone, open the Wi-Fi settings and
join the one called `esp32-sipserver`. It has no password yet. If your box has a screen, scan
the code on it instead.

The setup page usually opens by itself. If it doesn't, open a browser and go to
`http://pocketdial.local`. If that doesn't open either, go to `http://192.168.4.1` on the box's
own Wi-Fi. With a cable, look up the box's address in your router.

## 2. Choose a password

It keeps other people out of the settings. Write it down: if you lose it, the only way back in
is to erase the box.

## 3. Add your first phone

1. Give it a name, like Kitchen, and pick a color.
2. Say what kind of phone it is. For **A cell phone or tablet**, open its camera and point it at
   the code on the page. For **This phone, the one I'm holding**, there is nothing to scan.
3. The page on the phone helps you get the free Linphone app and set it up. On an iPhone, you
   scan the same code a second time, with **Scan QR code** inside Linphone.
   If the page won't open, or Linphone says "Invalid URI", the phone is on a different Wi-Fi.
4. The phone rings. Pick it up and say something. If you hear yourself, it works.

Allow the microphone when the app asks for it.

**Using a desk phone?** Pick **A desk phone** and type the lines it shows into the phone's own
settings.

## 4. Add another and call it

Press **Add a phone** and do it again. The first phone is number 1001 and the next is 1002. Dial
1002 on the first one.

## Make 911 work

Phones on this box can call each other, and that's all, until you connect an outside line from a
phone provider. The red strip at the top of the page stays until you do. Press **Fix this** and
follow the four steps. Test with **933**, which reads your address back to you. Don't dial 911 to
test.

## Good to know

| Dial | What it does |
|---|---|
| 777 | Plays your voice back, to check the sound |
| 999 | Rings every phone. Whoever picks up first gets the call |
| 796 | Plays your messages, if you turned on voicemail |
| 888 | Everyone who dials it is in the same call |

- **Lock the Wi-Fi.** If you use the box's own Wi-Fi, anyone nearby can join it and listen in
  until you set a password in **Settings**, **Lock the Wi-Fi**.
- **Protect a phone's number.** Open the phone on the page and set a password for it.
- **Something wrong?** See [Troubleshooting](TROUBLESHOOTING.md). For every setting and how it
  works inside, see the [Setup guide](SETUP_GUIDE.md).
