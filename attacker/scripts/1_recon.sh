#!/bin/sh
# Attack 1: reconnaissance. Find hosts with Modbus open, then ask the PLC who it is.
set -x
nmap -sS -p 502 --open 172.30.0.0/24
nmap -sS --top-ports 100 172.30.0.10
nmap -sS -sV -p 502 --script modbus-discover 172.30.0.10
