use std::io::Write;

use vmm_sys_util::eventfd::EventFd;

use crate::Error;

const DATA: u16 = 0;
const INTERRUPT_ENABLE: u16 = 1;
const INTERRUPT_ID: u16 = 2;
const LINE_CONTROL: u16 = 3;
const LINE_STATUS: u16 = 5;

const TRANSMIT_INTERRUPT: u8 = 0b10;
const DIVISOR_ACCESS: u8 = 1 << 7;
const TRANSMITTER_EMPTY: u8 = 0x60;
const NO_INTERRUPT: u8 = 1;

pub(crate) struct Serial {
    registers: [u8; 8],
    transmit_pending: bool,
    line: EventFd,
}

impl Serial {
    pub(crate) fn new(line: EventFd) -> Self {
        Self {
            registers: [0; 8],
            transmit_pending: false,
            line,
        }
    }

    pub(crate) fn read(&mut self, offset: u16) -> u8 {
        match offset {
            INTERRUPT_ID if std::mem::take(&mut self.transmit_pending) => TRANSMIT_INTERRUPT,
            INTERRUPT_ID => NO_INTERRUPT,
            LINE_STATUS => TRANSMITTER_EMPTY,
            _ => self.registers[usize::from(offset)],
        }
    }

    pub(crate) fn write(&mut self, offset: u16, value: u8) -> Result<(), Error> {
        let divisor = self.registers[usize::from(LINE_CONTROL)] & DIVISOR_ACCESS != 0;
        match offset {
            DATA if !divisor => std::io::stderr().write_all(&[value])?,
            INTERRUPT_ENABLE if divisor => return Ok(()),
            _ => self.registers[usize::from(offset)] = value,
        }
        let enabled = self.registers[usize::from(INTERRUPT_ENABLE)] & TRANSMIT_INTERRUPT != 0;
        if enabled && !divisor && matches!(offset, DATA | INTERRUPT_ENABLE) {
            self.transmit_pending = true;
            self.line.write(1)?;
        }
        Ok(())
    }
}
