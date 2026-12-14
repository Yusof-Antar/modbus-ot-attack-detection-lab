| Attack | Detected | Alerts (rule: count) |
|---|---|---|
| 1_recon | yes | 1000004 OT Modbus READ from non-HMI host: 1<br>1000005 OT Modbus device fingerprinting (FC 17): 1<br>1000006 OT Modbus device fingerprinting (FC 43): 1<br>1000007 OT connection to PLC port 502 from unknown host: 3<br>1000008 OT port scan against PLC: 5 |
| 2_read_all | yes | 1000004 OT Modbus READ from non-HMI host: 1 |
| 3_open_breaker | yes | 1000001 OT Modbus WRITE from unauthorized host: 1<br>1000003 OT breaker command (coil write) from unauthorized host: 1 |
| 4_lower_setpoint | yes | 1000001 OT Modbus WRITE from unauthorized host: 1<br>1000002 OT write to protection trip setpoint (HR 10): 1<br>1000010 OT CRITICAL trip setpoint set below operating temperature: 1 |
| 5_flood | yes | 1000007 OT connection to PLC port 502 from unknown host: 1<br>1000009 OT Modbus request flood: 2 |
| 6_restore | yes | 1000001 OT Modbus WRITE from unauthorized host: 2<br>1000002 OT write to protection trip setpoint (HR 10): 1<br>1000003 OT breaker command (coil write) from unauthorized host: 1 |

Baseline: 2.0 min of normal HMI traffic, 240 Modbus transactions logged, 0 alerts (false positives)

| Rule (sid) | Alerts |
|---|---|
| 1000008 OT port scan against PLC | 5 |
| 1000007 OT connection to PLC port 502 from unknown host | 4 |
| 1000001 OT Modbus WRITE from unauthorized host | 4 |
| 1000004 OT Modbus READ from non-HMI host | 2 |
| 1000003 OT breaker command (coil write) from unauthorized host | 2 |
| 1000002 OT write to protection trip setpoint (HR 10) | 2 |
| 1000009 OT Modbus request flood | 2 |
| 1000005 OT Modbus device fingerprinting (FC 17) | 1 |
| 1000006 OT Modbus device fingerprinting (FC 43) | 1 |
| 1000010 OT CRITICAL trip setpoint set below operating temperature | 1 |
