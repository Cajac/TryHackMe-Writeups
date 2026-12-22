# Cold Boot

- [Room information](#room-information)
- [Solution](#solution)
- [References](#references)

## Room information

```text
Type: Walkthrough
Difficulty: Easy
Tags: -
Meta Tags: Walkthrough, Walk-through, Write-up, Writeup
Subscription type: Free
Description:
This room covers the basic components of a computer system.
```

Room link: [https://tryhackme.com/room/insideacomputerQwe](https://tryhackme.com/room/insideacomputerQwe)  
Writeup author link: [Cajac](https://tryhackme.com/p/Cajac)

## Solution

### Case briefing

A workstation was pulled from a breach scene. The suspect was gone before anyone arrived. All you have is the machine, in pieces, and a case file with notes from the scene.

Some of the recovered components aren't from this machine. To rebuild it, you'll need to know what each part does, how it connects to the motherboard, and read the evidence closely enough to tell what belongs.

### Objective

Assemble the machine, boot it, find the evidence file, and email it to the senior analyst to close the case.

---------------------------------------------------------------------------

### Case File

Hi! Welcome to TryHackMe Forensics Labs.

This machine here came straight from a breach scene. The suspect was long gone by the time we showed up, but not before tearing the PC apart to slow us down. Our team collected everything they found at the scene and laid it out on that table. But here's the thing: some of those parts are impostors. Planted there just to confuse us.

What we do know is this: the machine only takes seven pieces. No more, no less.

So here's what you're gonna do. Check the evidence tags to learn what each component does. Figure out which seven actually belong. Rebuild the machine. Then recover the evidence file.

Once you've got it, email me the evidence flag.

And hey - if you get stuck, the case file's right there for a refresher. Or just hit the intercom and I can help you.

### Parts & Function

What each component does, and where it belongs.

#### Central Processing Unit (CPU)

**Function**: Processes every program, click, and instruction, and tells the other components what to do.
**Position**: CPU socket on the motherboard

#### Random Access Memory (RAM)

**Function**: Temporarily stores the data the computer is currently using so it can be accessed quickly. Its contents are lost when the power is switched off.
**Position**: DIMM slots on the motherboard

#### Power Supply Unit (PSU)

**Function**: Takes electricity from the wall and converts it into the correct voltage for the computer’s internal components.
**Position**: Mounted at the edge of the chassis

#### Laptop Power Charger

**Function**: Converts electricity from a wall outlet into the DC power required by a laptop.
**Position**: Outside the computer, connected to a wall outlet

#### Network Adapter

**Function**: Sends and receives data over a network, allowing the computer to connect to other devices and the internet.
**Position**: Inside the chassis near the rear

#### Wi-Fi Dongle

**Function**: Adds wireless network connectivity to a computer through an external USB connection.
**Position**: USB port on the outside of the chassis

#### Input / Output Panel (I/O)

**Function**: Provides the external ports used to connect devices, including USB, HDMI, audio, and Ethernet.
**Position**: Rear opening of the chassis

#### Solid State Drive (SSD)

**Function**: Permanently stores files, applications, and the operating system. It is fast, silent, and has no moving parts.
**Position**: Mounted directly on the motherboard

#### Hard Disk Drive (HDD)

**Function**: Permanently stores files using spinning magnetic disks and moving parts.
**Position**: Drive bay inside the chassis

#### Graphics Card (GPU)

**Function**: Creates the visuals shown on the screen and processes images, video, and 3D graphics.
**Position**: PCIe x16 slot on the motherboard

#### Laptop Graphics Card (GPU)

**Function**: Creates visuals and processes images, video, and 3D graphics using smaller, lower-powered hardware.
**Position**: Integrated into or mounted directly on a laptop motherboard

---------------------------------------------------------------------------

### Assembly

Of the 11 parts above, assemble all but:

- Laptop Power Charger
- Wi-Fi Dongle
- Hard Disk Drive (HDD)
- Laptop Graphics Card (GPU)

Note: SSD is used instead of HDD because of higher performance.

### Answer questions at the desktop

Power on the computer and wait for it to boot.

Then answer the following questions to get the flag:

#### What is the primary function of the Graphics Processing Unit (GPU)?

Answer: `C - Renders images and visual output to the screen`

#### What does the Power Supply Unit (PSU) do?

Answer: `B - Converts main electricity into voltages each component needs`

#### What happens if the Central Processinf Unit (CPU) is missing?

Answer: `C - Nothing executes - the machine cannot function at all`

#### What is the role of the Motherboard (MOBO)?

Answer: `C - It connects and routes communication between all components`

---------------------------------------------------------------------------

For additional information, please see the references below.

## References

- [Central processing unit - Wikipedia](https://en.wikipedia.org/wiki/Central_processing_unit)
- [Graphics processing unit - Wikipedia](https://en.wikipedia.org/wiki/Graphics_processing_unit)
- [Hard disk drive - Wikipedia](https://en.wikipedia.org/wiki/Hard_disk_drive)
- [Motherboard - Wikipedia](https://en.wikipedia.org/wiki/Motherboard)
- [Random-access memory - Wikipedia](https://en.wikipedia.org/wiki/RAM_memory)
- [Solid-state drive - Wikipedia](https://en.wikipedia.org/wiki/Solid-state_drive)
