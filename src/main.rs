mod shadybank;
use shadybank::{Client, MagData};

// Example of how to monitor card & card reader state changes.
use pcsc::*;

fn parse_hex(hex_str: &str) -> Vec<u8> {
    let mut hex_bytes = hex_str
        .as_bytes()
        .iter()
        .filter_map(|b| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        })
        .fuse();

    let mut bytes = Vec::new();
    while let (Some(h), Some(l)) = (hex_bytes.next(), hex_bytes.next()) {
        bytes.push(h << 4 | l)
    }
    bytes
}

fn main() {
    let mut sb = Client::new(None);

    println!("Logging in to shadybank...");
    if sb.login("your_username", "your_password").is_err() {
        println!("Couldn't login to shadybank");
        return;
    }
    println!("Logged in to shadybank!");

    let ctx = Context::establish(Scope::User).expect("failed to establish context");

    let mut readers_buf = [0; 2048];
    let mut reader_states = vec![
        // Listen for reader insertions/removals, if supported.
        ReaderState::new(PNP_NOTIFICATION(), State::UNAWARE),
    ];
    loop {
        // Remove dead readers.
        fn is_dead(rs: &ReaderState) -> bool {
            rs.event_state().intersects(State::UNKNOWN | State::IGNORE)
        }
        for rs in &reader_states {
            if is_dead(rs) {
                println!("Removing {:?}", rs.name());
            }
        }
        reader_states.retain(|rs| !is_dead(rs));

        // Add new readers.
        let names = ctx
            .list_readers(&mut readers_buf)
            .expect("failed to list readers");
        for name in names {
            if !reader_states.iter().any(|rs| rs.name() == name) {
                println!("Adding {:?}", name);
                reader_states.push(ReaderState::new(name, State::UNAWARE));
            }
        }

        // Update the view of the state to wait on.
        for rs in &mut reader_states {
            rs.sync_current_state();
        }

        // Wait until the state changes.
        ctx.get_status_change(None, &mut reader_states)
            .expect("failed to get status change");

        // Print current state.
        println!();
        for rs in &reader_states {
            if rs.name() != PNP_NOTIFICATION() {
                println!("{:?} {:?} {:x?}", rs.name(), rs.event_state(), rs.atr());
                if rs.event_state().contains(State::PRESENT) {
                    // Connect to the card.
                    let mut card = match ctx.connect(rs.name(), ShareMode::Shared, Protocols::ANY) {
                        Ok(card) => card,
                        Err(Error::NoSmartcard) => {
                            println!("A smartcard is not present in the reader.");
                            return;
                        }
                        Err(err) => {
                            eprintln!("Failed to connect to card: {}", err);
                            std::process::exit(1);
                        }
                    };
                    // Request the UID of the card.
                    let requid = b"\xff\xca\x00\x00\x00";
                    println!("Sending UID request: {:x?}", requid);
                    let mut ruid_buf = [0; MAX_BUFFER_SIZE];
                    let ruid = match card.transmit(requid, &mut ruid_buf) {
                        Ok(ruid) => ruid,
                        Err(err) => {
                            eprintln!("Failed to transmit APDU command to card: {}", err);
                            std::process::exit(1);
                        }
                    };
                    println!("UID response: {:x?}", ruid);

                    // Send an APDU command.
                    let apdu = b"\xff\x00\x00\x00\x04\xd4\x42\x1a\x00";
                    println!("Sending APDU: {:x?}", apdu);
                    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];
                    let rapdu = match card.transmit(apdu, &mut rapdu_buf) {
                        Ok(rapdu) => rapdu,
                        Err(err) => {
                            eprintln!("Failed to transmit APDU command to card: {}", err);
                            std::process::exit(1);
                        }
                    };
                    println!("APDU response: {:x?}", rapdu);

                    // Take the last 8 bytes of the response - this is our challenge.
                    let challenge = &rapdu[4..12];
                    println!("Challenge: {:x?}", challenge);

                    let chalchal = sb.nfc_challenge(&ruid[0..7], challenge).unwrap();
                    println!("Challenge response: {:?}", chalchal);

                    // Parse out the string as an slice of bytes.
                    let chalchal_parsed = parse_hex(&chalchal);
                    println!("Challenge response parsed: {:x?}", chalchal_parsed);

                    // Put 0xFF,0x00,0x00,0x00,0x13,0xD4,0x42,0xAF in front of the challenge response parse
                    let mut chalchal_apdu = vec![0xFF, 0x00, 0x00, 0x00, 0x13, 0xD4, 0x42, 0xAF];
                    chalchal_apdu.extend(chalchal_parsed);
                    println!("Challenge challenge APDU: {:x?}", chalchal_apdu);
                    let mut chalresp_buf = [0; MAX_BUFFER_SIZE];
                    let chalresp = match card.transmit(&chalchal_apdu, &mut chalresp_buf) {
                        Ok(chalresp) => chalresp,
                        Err(err) => {
                            eprintln!("Failed to transmit APDU command to card: {}", err);
                            std::process::exit(1);
                        }
                    };

                    println!("Challenge challenge response: {:x?}", chalresp);
                    if chalresp.len() < 14 {
                        println!("Invalid response length");
                        continue;
                    }
                    let chalresp = &chalresp[4..12];
                    let nfc_token = sb.nfc_response(&ruid[0..7], challenge, chalresp).unwrap();
                    println!("NFC Token: {:?}", nfc_token);

                    println!("Attempting activation...");
                    let instructions = sb.nfc_activate(&nfc_token).unwrap();

                    println!("Instructions: {:?}", instructions);
                    for instruction in instructions {
                        let mut cmd_adpu = vec![0xFF, 0x00, 0x00, 0x00];
                        let cmd = parse_hex(&instruction);
                        cmd_adpu.push(cmd.len() as u8 + 2);
                        cmd_adpu.extend([0xd4, 0x42]);
                        cmd_adpu.extend(cmd);
                        println!("Sending APDU: {:x?}", cmd_adpu);
                        let mut rapdu_buf = [0; MAX_BUFFER_SIZE];
                        let cmd_rapdu = match card.transmit(&cmd_adpu, &mut rapdu_buf) {
                            Ok(rapdu) => rapdu,
                            Err(err) => {
                                eprintln!("Failed to transmit APDU command to card: {}", err);
                                std::process::exit(1);
                            }
                        };
                        println!("Got resp: {:x?}", cmd_rapdu);
                    }

                    // Read a line from stdin to get a magstripe
                    println!("Enter magstripe data: ");
                    let mut magstripe = String::new();
                    std::io::stdin().read_line(&mut magstripe).unwrap();
                    if sb
                        .nfc_post_link(&MagData::Stripe(magstripe), &nfc_token)
                        .is_ok()
                    {
                        println!("Linked magstripe data to NFC token");
                    } else {
                        println!("Failed to link magstripe data to NFC token");
                    }
                }
            }
        }
    }
}
