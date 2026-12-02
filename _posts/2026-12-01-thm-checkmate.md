---
title: "THM: Checkmate"
date: 2026-12-01 18:00:00 -0600
categories: [Red Team, TryHackMe]
tags: [Bruteforce, password cracking, hash cracking, offensive, SSH]
description: "Series of 5 levels or challenges practicing using hydra (mainly) to bruteforce login pages and SSH."
media_subpath: /assets/img/posts/thm-checkmate/
---

| | |
|---|---|
| **Platform** | TryHackMe ([Checkmate](https://tryhackme.com/room/checkmate)) |
| **Type** | Offensive Security |
| **Tools** |Hydra,CeWL,CUPP,crunch,hashes.com  |


## Summary

Checkmate is an easy box that's basically five password-cracking challenges back to back. It's not a classic CTF. No enumeration was required and the instructions laid out very helpful hints at each level. However, it was a lot of fun and good practice using Hydra and becoming more familiar with the syntax and commands. 

## Steps

### Challenge 1 — Firewall (port 5001)

Brute-force the firewall login on port 5001. The hint says default creds are in place and the username is `admin`, so I just needed the password. Ran Hydra with the classic rockyou.txt wordlist:

```
hydra -l admin -P /usr/share/wordlists/seclists/Passwords/Leaked-Databases/rockyou.txt 10.64.148.162 -s 5001 http-post-form "/login:username=^USER^&password=^PASS^:F=Invalid credentials"
```

Got valid creds and logged in.

![Credentials](Challenge1Hydracredentials.png)

![Proof of Login](Challenge1ProofOfLogin.png)

### Challenge 2 — Job portal (jobs.thm) (port 5002)

The task hint says the password is a common company buzzword, and the landing page has a section where the company's motto or "values" are listed. So I used CeWL to scrape the site into a wordlist:

```
cewl -d 2 -m 5 --lowercase -w keywords.txt http://jobs.thm:5002
```

Didn't clean it up at all — used it exactly as scraped. Then used Hydra again with that list. Took me a few tries because I kept messing up the Hydra command (forgot the `=` after username and password), but once I got it right I got valid creds and logged into the job portal.

```
hydra -l marco -P ~/ThmBoxes/checkmate/keywords.txt -s 5002 10.64.148.162 http-post-form "/login:username=^USER^&password=^PASS^:F=Invalid credentials"
```

![Hydra Credentials](Challenge2Hydracredentials.png)

![Proof of login](Challenge2ProofOfLogin.png)

### Challenge 3 — Marco's account (thm.social) (port 5003)

Hint says to use Marco's personal info for the password. Logging into the portal in the last step (turns out it's Marco's account) shows his info:

- First name: Marco
- Surname: Bianchi
- Nickname: marky
- Birthday: 14021995 (DDMMYYYY)

Built a custom wordlist from that with CUPP. CUPP is not an official tool. It's an unofficial python tool available from github(link to the repo posted below) I cloned it into the VM as shown below and then used the -i mode to build the custom wordlist:

```
git clone https://github.com/Mebus/cupp.git
python3 cupp.py -i
```

Once it was done I moved `marco.txt` into my working dir and ran Hydra with it as the wordlist. First couple tries failed — turned out the "Invalid credentials" fail message actually had a period on the end ("Invalid credentials.") and my command was missing it. They got sneaky here. Then I realized I'd also dropped the `&` between `username=` and `password=`. Careless. 

![Invalid credentials PERIOD](Challenge3LoginPageInvalidCredentialsPERIOD.png)

![Failed Hydra](Challenge3FailedHydra.png)

After several attempts and some head scratching I fixed both and it worked. Obtained a valid password and then logged into what looks like a twitter(x.com) or LinkedIn mockup, and there's a post from Marco about his password habit: capitalize a company keyword, add a year or number, and stick a `!` on the end (e.g. `Keyword2024!`). Turns out that information was valuable for challenge 5.

```
hydra -l marco -P ~/ThmBoxes/checkmate/marco.txt -s 5003 10.64.148.162 http-post-form "/login:username=^USER^&password=^PASS^:F=Invalid credentials."
```

![Challenge 3 Hydra Credentials](Challenge3Hydracredentials.png)

![Proof of Login](Challenge3ProofOfLogin.png)

### Challenge 4 — Profile picture filename

The challenge here had nothing to do with a password. Needed to find the original filename of Marco's recently uploaded profile picture on the mockup site that I just got into. The hint says the platform renames uploads to the SHA-256 hash of the original filename, saved as `(hash).png`.

Opened dev tools (F12) → Network tab, refreshed, and there was an obvious hash sitting there with `.png` on the end — that's the one to crack. Dropped it into hashes.com first just to check (easiest option before firing up something like JohntheRipper or Hashcat) and it came back as `family`. Nice! 

![Hash Location](Challenge4HashLocation.png)

![Hash Cracked](Challenge4HashCracked.png)

![Proof of Success](Challenge4ProofOfSuccess.png)

### Challenge 5 — SSH

The final task was to brute-force SSH, and the username was given as `marco`. This is where Marco's password pattern from challenge 3 comes in. In Marco's post he also posted tags with keywords similar to the buzzwords found on the landing page in challenge 2. Used crunch to build a wordlist matching the pattern — capitalized keyword + number + `!` (swap `Checkmate` for the actual keywords found in his post):

```
crunch 13 13 -t Security20%%! > crunchpasslist.txt
```

```
crunch 15 15 -t Excellence20%%! >> crunchpasslist.txt
```

```
crunch 15 15 -t Innovation20%%! >> crunchpasslist.txt
```

```
crunch 12 12 -t Digital20%%! >> crunchpasslist.txt
```

```
crunch 10 10 -t Cloud20%%! >> crunchpasslist.txt
```
Note: The first crunch command used a single ">" to create and store the results in crunchpasslist.txt. The following crunch commands used ">>" to APPEND to the existing list. 

Then Hydra at SSH using the wordlist that was just created:

```
hydra -l marco -P ~/ThmBoxes/checkmate/crunchpasslist.txt 10.64.148.162 ssh
```

With that valid credentials were obtained and the box is done!

![HydraSSH credentials](HydraSSHLoginProof.png)

![Challenge 5 Proof of success](Challenge5ProofOfLogin.png)

## Lessons Learned

The main takeaway from this challenge is password strength and complexity matter and could have likely prevented the brute-force paths we used or made it MUCH harder and maybe not worthwhile. Also don't ever post your password format to social media haha! Overall this wasn't a super hard challenge or box, but I did need more practice with Hydra and I enjoyed doing it. I messed up the syntax in careless ways several times so if I learned anything it's to double check and carefully re-read your commands before you send them. This was a fun little challenge and I recommend it for practice using Hydra and building wordlists. I didn't know CUPP existed prior to this, and it was the perfect tool for the job, so it's nice to add that to the toolbelt if it's ever needed again. 
