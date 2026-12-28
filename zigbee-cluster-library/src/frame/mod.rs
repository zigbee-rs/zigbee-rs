//! The ZCL frame.
//!
//! See Section 2.4.1
//!
//! A frame is a [`ZclHeader`] followed by a [`ZclFramePayload`], which is
//! either a global command over attributes or a cluster-specific command.
#![allow(missing_docs)]
// defmt's `Format` derive on `Status` names the deprecated variants, and an
// item-level `allow` does not reach into the derive's expansion
#![cfg_attr(feature = "defmt", allow(deprecated))]

pub mod header;
pub mod payload;

use byte::BytesExt;
use byte::TryRead;
use byte::TryWrite;
use byte::ctx;
use heapless::Vec;
use zigbee_macros::impl_byte;

use crate::frame::header::ZclHeader;
use crate::frame::payload::ZclFramePayload;
use crate::types::data_types::ZclDataType;

impl_byte! {
    /// ZCL Frame
    ///
    /// See Section 2.4.1
    #[derive(Debug, PartialEq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct ZclFrame<'a> {
        pub header: ZclHeader,
        #[ctx = &header]
        #[ctx_write = ()]
        pub payload: ZclFramePayload<'a>,
    }
}

/// Status enumeration
///
/// See Section 2.6.3
///
/// The spec notes that deprecated values should not be used in a transmitted
/// message and received values should be processed as if the value were the
/// replacement status value instead. For compatibility, the replacements will
/// be performed when serializing or deserializing from bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum Status {
    /// Operation was successful.
    Success = 0x00,
    /// Operation was not successful.
    Failure = 0x01,
    /// The sender of the command does not have authorization to carry out this
    /// command.
    NotAuthorized = 0x7e,
    Reserved = 0x7f,
    /// The command appears to contain the wrong fields, as detected either by
    /// the presence of one or more invalid field entries or by there being
    /// missing fields. Command not carried out. Implementer has discretion as
    /// to whether to return this error or [`Status::InvalidField`].
    MalformedCommand = 0x80,
    /// The specified command is not supported on the device. Command not
    /// carried out.
    UnsupCommand = 0x81,
    /// ~The specified general ZCL command is not supported on the device.~
    ///
    /// Use [`Status::UnsupCommand`]
    #[deprecated(since = "0.1.0-alpha.4", note = "Use `Status::UnsupCommand`")]
    UnsupGeneralCommand = 0x82,
    /// ~A manufacturer specific unicast, cluster specific command was received
    /// with an unknown manufacturer code, or the manufacturer code was
    /// recognized but the command is not supported.~
    ///
    /// Use [`Status::UnsupCommand`]
    #[deprecated(since = "0.1.0-alpha.4", note = "Use `Status::UnsupCommand`")]
    UnsupManufClusterCommand = 0x83,
    /// ~A manufacturer specific unicast, ZCL specific command was received with
    /// an unknown manufacturer code, or the manufacturer code was recognized
    /// but the command is not supported.~
    ///
    /// Use [`Status::UnsupCommand`]
    #[deprecated(since = "0.1.0-alpha.4", note = "Use `Status::UnsupCommand`")]
    UnsupManufGeneralCommand = 0x84,
    /// At least one field of the command contains an incorrect value, according
    /// to the specification the device is implemented to
    InvalidField = 0x85,
    /// The specified attribute does not exist on the device.
    UnsupportedAttribute = 0x86,
    /// Out of range error or set to a reserved value. Attribute keeps its old
    /// value.
    ///
    /// Note that an attribute value may be out of range if an attribute is
    /// related to another, e.g., with minimum and maximum attributes. See the
    /// individual attribute descriptions for specific details.
    InvalidValue = 0x87,
    /// Attempt to write a read-only attribute.
    ReadOnly = 0x88,
    /// An operation failed due to an insufficient amount of free space
    /// available.
    InsufficientSpace = 0x89,
    /// ~An attempt to create an entry in a table failed due to a duplicate
    /// entry already being present in the table.~
    ///
    /// Use [`Status::Success`]
    #[deprecated(since = "0.1.0-alpha.4", note = "Use `Status::Success`")]
    DuplicateExists = 0x8a,
    /// The requested information (e.g., table entry) could not be found.
    NotFound = 0x8b,
    /// Periodic reports cannot be issued for this attribute.
    UnreportableAttribute = 0x8c,
    /// The data type given for an attribute is incorrect. Command not carried
    /// out.
    InvalidDataType = 0x8d,
    /// The selector for an attribute is incorrect.
    InvalidSelector = 0x8e,
    /// ~A request has been made to read an attribute that the requestor is not
    /// authorized to read. No action taken.~
    ///
    /// Use [`Status::NotAuthorized`]
    #[deprecated(since = "0.1.0-alpha.4", note = "Use Status::NotAuthorized")]
    WriteOnly = 0x8f,
    /// ~Setting the requested values would put the device in an inconsistent
    /// state on startup. No action taken.~
    ///
    /// Use [`Status::Failure`]
    #[deprecated(since = "0.1.0-alpha.4", note = "Use `Status::Failure`")]
    InconsistentStartupState = 0x90,
    /// ~An attempt has been made to write an attribute that is present but is
    /// defined using an out-of-band method and not over the air.~
    ///
    /// Use [`Status::Failure`]
    #[deprecated(since = "0.1.0-alpha.4", note = "Use `Status::Failure`")]
    DefinedOutOfBand = 0x91,
    /// The supplied values (e.g., contents of table cells) are inconsistent.
    ///
    /// Never used.
    ReservedInconsistent = 0x92,
    /// ~The credentials presented by the device sending the command are not
    /// sufficient to perform this action.~
    ///
    /// Use [`Status::Failure`]
    #[deprecated(since = "0.1.0-alpha.4", note = "Use `Status::Failure`")]
    ActionDenied = 0x93,
    /// The exchange was aborted due to excessive response time.
    Timeout = 0x94,
    /// Failed case when a client or a server decides to abort the upgrade
    /// process.
    Abort = 0x95,
    /// Invalid OTA upgrade image (ex. failed signature validation or signer
    /// information check or CRC check).
    InvalidImage = 0x96,
    /// Server does not have data block available yet.
    WaitForData = 0x97,
    /// No OTA upgrade image available for the client.
    NoImageAvailable = 0x98,
    /// The client still requires more OTA upgrade image files to successfully
    /// upgrade.
    RequireMoreImage = 0x99,
    /// The command has been received and is being processed.
    NotificationPending = 0x9a,
    /// ~An operation was unsuccessful due to a hardware failure.~
    ///
    /// Use [`Status::Failure`]
    #[deprecated(since = "0.1.0-alpha.4", note = "Use `Status::Failure`")]
    HardwareFailure = 0xc0,
    /// ~An operation was unsuccessful due to a software failure.~
    ///
    /// Use [`Status::Failure`]
    #[deprecated(since = "0.1.0-alpha.4", note = "Use `Status::Failure`")]
    SoftwareFailure = 0xc1,
    /// An error occurred during calibration.
    ///
    /// Never used.
    ReservedCalibration = 0xc2,
    /// The cluster is not supported.
    UnsupportedCluster = 0xc3,
    /// ~Limit of attribute range reached. Value is trimmed to closest limit
    /// (maximum or minimum).~
    ///
    /// Use [`Status::Success`]
    #[deprecated(since = "0.1.0-alpha.4", note = "Use `Status::Success`")]
    LimitReached = 0xc4,
    Unknown,
}

impl Status {
    /// Decode a status byte, substituting each deprecated value with its
    /// replacement (2.6.3).
    pub const fn from_u8(raw: u8) -> Option<Self> {
        Some(match raw {
            0x00 | 0x8a | 0xc4 => Self::Success,
            0x01 | 0x90 | 0x91 | 0x93 | 0xc0 | 0xc1 => Self::Failure,
            0x7e | 0x8f => Self::NotAuthorized,
            0x7f => Self::Reserved,
            0x80 => Self::MalformedCommand,
            0x81..=0x84 => Self::UnsupCommand,
            0x85 => Self::InvalidField,
            0x86 => Self::UnsupportedAttribute,
            0x87 => Self::InvalidValue,
            0x88 => Self::ReadOnly,
            0x89 => Self::InsufficientSpace,
            0x8b => Self::NotFound,
            0x8c => Self::UnreportableAttribute,
            0x8d => Self::InvalidDataType,
            0x8e => Self::InvalidSelector,
            0x92 => Self::ReservedInconsistent,
            0x94 => Self::Timeout,
            0x95 => Self::Abort,
            0x96 => Self::InvalidImage,
            0x97 => Self::WaitForData,
            0x98 => Self::NoImageAvailable,
            0x99 => Self::RequireMoreImage,
            0x9a => Self::NotificationPending,
            0xc2 => Self::ReservedCalibration,
            0xc3 => Self::UnsupportedCluster,
            _ => return None,
        })
    }

    /// Encode a status byte, substituting each deprecated variant with its
    /// replacement (2.6.3).
    #[allow(deprecated)]
    pub const fn to_u8(self) -> Option<u8> {
        Some(match self {
            Self::Unknown => return None,
            Self::UnsupGeneralCommand
            | Self::UnsupManufClusterCommand
            | Self::UnsupManufGeneralCommand => Self::UnsupCommand as u8,
            Self::DuplicateExists | Self::LimitReached => Self::Success as u8,
            Self::WriteOnly => Self::NotAuthorized as u8,
            Self::InconsistentStartupState
            | Self::DefinedOutOfBand
            | Self::ActionDenied
            | Self::HardwareFailure
            | Self::SoftwareFailure => Self::Failure as u8,
            other => other as u8,
        })
    }
}

impl<'a> TryRead<'a, ()> for Status {
    fn try_read(bytes: &'a [u8], _: ()) -> byte::Result<(Self, usize)> {
        let offset = &mut 0;
        let raw: u8 = bytes.read_with(offset, ctx::LE)?;
        let status = Self::from_u8(raw).ok_or(bad_input!("unknown ZCL status byte"))?;
        Ok((status, *offset))
    }
}

impl TryWrite<()> for Status {
    fn try_write(self, bytes: &mut [u8], _: ()) -> byte::Result<usize> {
        let offset = &mut 0;
        let raw = self.to_u8().ok_or(bad_input!("unknown ZCL status"))?;
        bytes.write_with(offset, raw, ctx::LE)?;
        Ok(*offset)
    }
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum GeneralCommand<'a, const CMD_ATTR_CAPACITY: usize = 16> {
    ReadAttributes(Vec<ReadAttribute, CMD_ATTR_CAPACITY>),
    ReadAttributesResponse(Vec<ReadAttributeResponse<'a>, CMD_ATTR_CAPACITY>),
    WriteAttributes(Vec<WriteAttribute<'a>, CMD_ATTR_CAPACITY>),
    WriteAttributesResponse(Vec<WriteAttributeStatus, CMD_ATTR_CAPACITY>),
    ReportAttributes(Vec<AttributeReport<'a>, CMD_ATTR_CAPACITY>),
    DefaultResponse(DefaultResponse),
}

impl_byte! {
    #[derive(Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct ReadAttribute {
        pub attribute_id: u16,
    }
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ReadAttributeResponse<'a> {
    pub attribute_id: u16,
    pub status: Status,
    pub value: Option<ZclDataType<'a>>,
}

impl<'a> TryRead<'a, ()> for ReadAttributeResponse<'a> {
    fn try_read(bytes: &'a [u8], _: ()) -> byte::Result<(Self, usize)> {
        let offset = &mut 0;
        let attribute_id = bytes.read_with(offset, ctx::LE)?;
        let status: Status = bytes.read_with(offset, ())?;
        let value = if status == Status::Success {
            let data_type: u8 = bytes.read_with(offset, ctx::LE)?;
            Some(bytes.read_with(offset, data_type)?)
        } else {
            None
        };

        Ok((
            Self {
                attribute_id,
                status,
                value,
            },
            *offset,
        ))
    }
}

impl TryWrite<()> for ReadAttributeResponse<'_> {
    fn try_write(self, bytes: &mut [u8], _: ()) -> byte::Result<usize> {
        let offset = &mut 0;
        bytes.write_with(offset, self.attribute_id, ctx::LE)?;
        bytes.write_with(offset, self.status, ())?;
        if self.status == Status::Success {
            let value = self.value.ok_or(bad_input!(
                "successful ReadAttributeResponse requires value"
            ))?;
            let type_id = value.type_id()?;
            bytes.write_with(offset, type_id, ctx::LE)?;
            bytes.write_with(offset, value, type_id)?;
        } else if self.value.is_some() {
            return Err(bad_input!(
                "failed ReadAttributeResponse must not include value"
            ));
        }
        Ok(*offset)
    }
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct WriteAttribute<'a> {
    pub attribute_id: u16,
    pub value: ZclDataType<'a>,
}

impl<'a> TryRead<'a, ()> for WriteAttribute<'a> {
    fn try_read(bytes: &'a [u8], _: ()) -> byte::Result<(Self, usize)> {
        let offset = &mut 0;
        let attribute_id = bytes.read_with(offset, ctx::LE)?;
        let data_type_id: u8 = bytes.read_with(offset, ctx::LE)?;
        let data_type = bytes.read_with(offset, data_type_id)?;

        Ok((
            Self {
                attribute_id,
                value: data_type,
            },
            *offset,
        ))
    }
}

impl TryWrite<()> for WriteAttribute<'_> {
    fn try_write(self, bytes: &mut [u8], _: ()) -> byte::Result<usize> {
        let offset = &mut 0;
        let data_type_id = self.value.type_id()?;
        bytes.write_with(offset, self.attribute_id, ctx::LE)?;
        bytes.write_with(offset, data_type_id, ctx::LE)?;
        bytes.write_with(offset, self.value, data_type_id)?;
        Ok(*offset)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct WriteAttributeStatus {
    pub status: Status,
    pub attribute_id: Option<u16>,
}

impl<'a> TryRead<'a, ()> for WriteAttributeStatus {
    fn try_read(bytes: &'a [u8], _: ()) -> byte::Result<(Self, usize)> {
        let offset = &mut 0;
        let status: Status = bytes.read_with(offset, ())?;
        let attribute_id = if status == Status::Success {
            None
        } else {
            Some(bytes.read_with(offset, ctx::LE)?)
        };
        Ok((
            Self {
                status,
                attribute_id,
            },
            *offset,
        ))
    }
}

impl TryWrite<()> for WriteAttributeStatus {
    fn try_write(self, bytes: &mut [u8], _: ()) -> byte::Result<usize> {
        let offset = &mut 0;
        bytes.write_with(offset, self.status, ())?;
        match (self.status, self.attribute_id) {
            (Status::Success, None) => {}
            (Status::Success, Some(_)) => {
                return Err(bad_input!(
                    "successful WriteAttributeStatus must not include attribute id"
                ));
            }
            (_, Some(attribute_id)) => bytes.write_with(offset, attribute_id, ctx::LE)?,
            (_, None) => {
                return Err(bad_input!(
                    "failed WriteAttributeStatus requires attribute id"
                ));
            }
        }
        Ok(*offset)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct DefaultResponse {
    pub command_identifier: u8,
    pub status: Status,
}

impl<'a> TryRead<'a, ()> for DefaultResponse {
    fn try_read(bytes: &'a [u8], _: ()) -> byte::Result<(Self, usize)> {
        let offset = &mut 0;
        let command_identifier = bytes.read_with(offset, ctx::LE)?;
        let status = bytes.read_with(offset, ())?;
        Ok((
            Self {
                command_identifier,
                status,
            },
            *offset,
        ))
    }
}

impl TryWrite<()> for DefaultResponse {
    fn try_write(self, bytes: &mut [u8], _: ()) -> byte::Result<usize> {
        let offset = &mut 0;
        bytes.write_with(offset, self.command_identifier, ctx::LE)?;
        bytes.write_with(offset, self.status, ())?;
        Ok(*offset)
    }
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct AttributeReport<'a> {
    pub attribute_id: u16,
    pub value: ZclDataType<'a>,
}

impl<'a> TryRead<'a, ()> for AttributeReport<'a> {
    fn try_read(bytes: &'a [u8], _: ()) -> byte::Result<(Self, usize)> {
        let offset = &mut 0;
        let attribute_id: u16 = bytes.read_with(offset, ctx::LE)?;
        let data_type: u8 = bytes.read_with(offset, ctx::LE)?;
        let data: ZclDataType = bytes.read_with(offset, data_type)?;

        let report = Self {
            attribute_id,
            value: data,
        };

        Ok((report, *offset))
    }
}

impl TryWrite<()> for AttributeReport<'_> {
    fn try_write(self, bytes: &mut [u8], _: ()) -> byte::Result<usize> {
        let offset = &mut 0;
        let data_type_id = self.value.type_id()?;
        bytes.write_with(offset, self.attribute_id, ctx::LE)?;
        bytes.write_with(offset, data_type_id, ctx::LE)?;
        bytes.write_with(offset, self.value, data_type_id)?;
        Ok(*offset)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic)]
    use byte::TryRead;
    use byte::TryWrite;

    use super::*;
    use crate::types::data_types::EnumN;
    use crate::types::data_types::SignedN;
    use crate::types::data_types::UnsignedN;
    use crate::types::data_types::ZclString;

    #[test]
    fn parse_attribute_report_payload() {
        let input: &[u8] = &[
            0x00, 0x00, // identifier
            0x29, 0xab, 0x03,
        ];

        let (report, _) = AttributeReport::try_read(input, ())
            .expect("Failed to read AttributeReport payload in test");

        assert_eq!(report.attribute_id, 0u16);
        assert_eq!(report.value, ZclDataType::SignedInt(SignedN::Int16(939)));
    }

    #[allow(clippy::panic)]
    #[test]
    fn zcl_general_command() {
        let input: &[u8] = &[
            0x18, // frame control
            0x01, // sequence number
            0x0A, // command identifier
            0x00, 0x00, 0x29, 0x3f, 0x0a, // payload
        ];

        let (frame, _) = ZclFrame::try_read(input, ()).expect("Failed to read ZclFrame");

        assert!(matches!(frame.payload, ZclFramePayload::GeneralCommand(_)));

        if let ZclFramePayload::GeneralCommand(cmd) = frame.payload {
            if let GeneralCommand::ReportAttributes(report) = cmd {
                assert_eq!(report.len(), 1);
                let attribute_report = report.first().expect("Expected ONE report in test");
                assert_eq!(attribute_report.attribute_id, 0u16);
                assert_eq!(
                    attribute_report.value,
                    ZclDataType::SignedInt(SignedN::Int16(2623))
                );
            } else {
                panic!("Report Attributes Command expected!");
            }
        } else {
            panic!("GeneralCommand expected!");
        }
    }

    #[allow(clippy::panic)]
    #[test]
    fn cluster_specific_command() {
        let input: &[u8] = &[
            0x19, // frame control
            0x01, // sequence number
            0x01, // command identifier
            0x00, 0x00, 0x29, 0x3f, 0x0a, // payload
        ];

        let (frame, _) = ZclFrame::try_read(input, ()).expect("Failed to read ZclFrame");

        let expected = &[0x00, 0x00, 0x29, 0x3f, 0x0a];
        assert!(matches!(
            frame.payload,
            ZclFramePayload::ClusterSpecificCommand { .. }
        ));
        if let ZclFramePayload::ClusterSpecificCommand { command_id, data } = frame.payload {
            assert_eq!(command_id.0, 0x01);
            assert_eq!(data, expected);
        } else {
            panic!("ClusterSpecificCommand expected!");
        }
    }

    #[test]
    fn cluster_specific_command_preserves_unknown_command_id() {
        let input: &[u8] = &[
            0x01, // frame control: cluster-specific
            0x01, // sequence number
            0x80, // cluster-specific command identifier
        ];

        let (frame, _) = ZclFrame::try_read(input, ()).expect("Failed to read ZclFrame");

        let ZclFramePayload::ClusterSpecificCommand { command_id, .. } = &frame.payload else {
            panic!("ClusterSpecificCommand expected!");
        };
        assert_eq!(command_id.0, 0x80);
        assert_eq!(frame.header.command_identifier.raw(), 0x80);

        let mut buf = [0u8; 8];
        let mut offset = 0usize;
        buf.write_with(&mut offset, frame, ())
            .expect("Failed to write ZclFrame");
        assert_eq!(offset, input.len());
        assert_eq!(&buf[..offset], input);
    }

    #[test]
    fn read_attributes_frame_roundtrips() {
        let input: &[u8] = &[
            0x00, // frame control: global, client to server
            0x11, // sequence number
            0x00, // Read Attributes
            0x00, 0x00, // ZCLVersion
            0x04, 0x00, // ManufacturerName
        ];

        let (frame, len) = ZclFrame::try_read(input, ()).expect("read attributes request parses");
        assert_eq!(len, input.len());

        let ZclFramePayload::GeneralCommand(GeneralCommand::ReadAttributes(attrs)) = &frame.payload
        else {
            panic!("ReadAttributesCommand expected");
        };
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0].attribute_id, 0x0000);
        assert_eq!(attrs[1].attribute_id, 0x0004);

        let mut output = [0u8; 16];
        let written = frame
            .try_write(&mut output, ())
            .expect("read attributes request writes");
        assert_eq!(written, input.len());
        assert_eq!(&output[..written], input);
    }

    #[test]
    fn write_attributes_frame_roundtrips() {
        let input: &[u8] = &[
            0x00, // frame control: global, client to server
            0x12, // sequence number
            0x02, // Write Attributes
            0x01, 0x00, // attribute id
            0x10, // boolean
            0x01, // true
            0x02, 0x00, // attribute id
            0x42, // character string
            0x02, b'O', b'K',
        ];

        let (frame, len) = ZclFrame::try_read(input, ()).expect("write attributes request parses");
        assert_eq!(len, input.len());

        let ZclFramePayload::GeneralCommand(GeneralCommand::WriteAttributes(attrs)) =
            &frame.payload
        else {
            panic!("WriteAttributesCommand expected");
        };
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0].value, ZclDataType::Bool(true));
        assert_eq!(
            attrs[1].value,
            ZclDataType::String(ZclString::CharString("OK"))
        );

        let mut output = [0u8; 32];
        let written = frame
            .try_write(&mut output, ())
            .expect("write attributes request writes");
        assert_eq!(written, input.len());
        assert_eq!(&output[..written], input);
    }

    #[test]
    fn basic_cluster_read_attributes_response_writes_spec_records() {
        let mut records = Vec::<ReadAttributeResponse<'_>, 16>::new();
        records
            .push(ReadAttributeResponse {
                attribute_id: 0x0000, // ZCLVersion
                status: Status::Success,
                value: Some(ZclDataType::UnsignedInt(UnsignedN::Uint8(8))),
            })
            .unwrap();
        records
            .push(ReadAttributeResponse {
                attribute_id: 0x0007, // PowerSource
                status: Status::Success,
                value: Some(ZclDataType::Enum(EnumN::Enum8(0x03))),
            })
            .unwrap();
        records
            .push(ReadAttributeResponse {
                attribute_id: 0x0004, // ManufacturerName
                status: Status::Success,
                value: Some(ZclDataType::String(ZclString::CharString("Acme"))),
            })
            .unwrap();

        let frame = ZclFrame {
            header: ZclHeader {
                frame_control: crate::frame::header::frame_control::FrameControl(0x18),
                manufacturer_code: None,
                sequence_number: 0x22,
                command_identifier:
                    crate::frame::header::command_identifier::CommandIdentifier::ReadAttributesResponse,
            },
            payload: ZclFramePayload::GeneralCommand(GeneralCommand::ReadAttributesResponse(
                records,
            )),
        };

        let expected: &[u8] = &[
            0x18, 0x22, 0x01, // header
            0x00, 0x00, 0x00, 0x20, 0x08, // ZCLVersion: success, uint8, 8
            0x07, 0x00, 0x00, 0x30, 0x03, // PowerSource: success, enum8, battery
            0x04, 0x00, 0x00, 0x42, 0x04, b'A', b'c', b'm', b'e',
        ];

        let mut output = [0u8; 32];
        let written = frame
            .try_write(&mut output, ())
            .expect("basic cluster read response writes");
        assert_eq!(written, expected.len());
        assert_eq!(&output[..written], expected);

        let (parsed, parsed_len) =
            ZclFrame::try_read(&output[..written], ()).expect("basic cluster read response parses");
        assert_eq!(parsed_len, expected.len());
        assert_eq!(parsed.header.sequence_number, 0x22);
    }

    #[test]
    fn write_attributes_response_all_success_roundtrips() {
        // all writes succeeded: single SUCCESS record, no attribute id
        let input: &[u8] = &[
            0x18, // frame control: global, server to client, default response disabled
            0x13, // sequence number
            0x04, // Write Attributes Response
            0x00, // SUCCESS — attribute id omitted
        ];

        let (frame, len) =
            ZclFrame::try_read(input, ()).expect("all-success write response parses");
        assert_eq!(len, input.len());

        let ZclFramePayload::GeneralCommand(GeneralCommand::WriteAttributesResponse(ref records)) =
            frame.payload
        else {
            panic!("WriteAttributesResponse expected");
        };
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, Status::Success);
        assert!(records[0].attribute_id.is_none());

        let mut output = [0u8; 8];
        let written = frame
            .try_write(&mut output, ())
            .expect("all-success write response writes");
        assert_eq!(written, input.len());
        assert_eq!(&output[..written], input);
    }

    #[test]
    fn write_attributes_response_failure_records_roundtrip() {
        // some writes failed: only the failed records are present, each with
        // attribute id
        let input: &[u8] = &[
            0x18, // frame control: global, server to client, default response disabled
            0x14, // sequence number
            0x04, // Write Attributes Response
            0x86, // UNSUPPORTED_ATTRIBUTE
            0x99, 0x88, // attribute id
        ];

        let (frame, len) = ZclFrame::try_read(input, ()).expect("failure write response parses");
        assert_eq!(len, input.len());

        let ZclFramePayload::GeneralCommand(GeneralCommand::WriteAttributesResponse(ref records)) =
            frame.payload
        else {
            panic!("WriteAttributesResponse expected");
        };
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, Status::UnsupportedAttribute);
        assert_eq!(records[0].attribute_id, Some(0x8899));

        let mut output = [0u8; 16];
        let written = frame
            .try_write(&mut output, ())
            .expect("failure write response writes");
        assert_eq!(written, input.len());
        assert_eq!(&output[..written], input);
    }

    #[test]
    fn write_attributes_response_parses_mixed_success_and_failure_gracefully() {
        // non-compliant senders may mix SUCCESS with failures; parse gracefully
        let input: &[u8] = &[
            0x18, // frame control
            0x15, // sequence number
            0x04, // Write Attributes Response
            0x00, // SUCCESS record — no attr id
            0x86, // UNSUPPORTED_ATTRIBUTE record
            0x01, 0x00, // attribute id
        ];
        let (frame, len) = ZclFrame::try_read(input, ()).expect("mixed response parses gracefully");
        assert_eq!(len, input.len());

        let ZclFramePayload::GeneralCommand(GeneralCommand::WriteAttributesResponse(ref records)) =
            frame.payload
        else {
            panic!("WriteAttributesResponse expected");
        };
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].status, Status::Success);
        assert!(records[0].attribute_id.is_none());
        assert_eq!(records[1].status, Status::UnsupportedAttribute);
        assert_eq!(records[1].attribute_id, Some(0x0001));
    }

    #[test]
    fn write_attributes_response_normalizes_mixed_to_failures_on_write() {
        // TryWrite drops SUCCESS records when failures are present
        let mut records = Vec::<WriteAttributeStatus, 16>::new();
        records
            .push(WriteAttributeStatus {
                status: Status::Success,
                attribute_id: None,
            })
            .unwrap();
        records
            .push(WriteAttributeStatus {
                status: Status::UnsupportedAttribute,
                attribute_id: Some(0x0001),
            })
            .unwrap();

        let frame = ZclFrame {
            header: ZclHeader {
                frame_control: crate::frame::header::frame_control::FrameControl(0x18),
                manufacturer_code: None,
                sequence_number: 0x20,
                command_identifier:
                    crate::frame::header::command_identifier::CommandIdentifier::WriteAttributesResponse,
            },
            payload: ZclFramePayload::GeneralCommand(GeneralCommand::WriteAttributesResponse(
                records,
            )),
        };

        let mut buf = [0u8; 16];
        let written = frame
            .try_write(&mut buf, ())
            .expect("normalizes mixed on write");
        let expected: &[u8] = &[
            0x18, 0x20, 0x04, // header
            0x86, 0x01, 0x00, // UNSUPPORTED_ATTRIBUTE for attribute 0x0001
        ];
        assert_eq!(&buf[..written], expected);
    }

    #[test]
    fn write_attributes_response_normalizes_multiple_success_to_single() {
        // multiple SUCCESS records collapse to a single SUCCESS on write
        let mut records = Vec::<WriteAttributeStatus, 16>::new();
        records
            .push(WriteAttributeStatus {
                status: Status::Success,
                attribute_id: None,
            })
            .unwrap();
        records
            .push(WriteAttributeStatus {
                status: Status::Success,
                attribute_id: None,
            })
            .unwrap();

        let frame = ZclFrame {
            header: ZclHeader {
                frame_control: crate::frame::header::frame_control::FrameControl(0x18),
                manufacturer_code: None,
                sequence_number: 0x20,
                command_identifier:
                    crate::frame::header::command_identifier::CommandIdentifier::WriteAttributesResponse,
            },
            payload: ZclFramePayload::GeneralCommand(GeneralCommand::WriteAttributesResponse(
                records,
            )),
        };

        let mut buf = [0u8; 8];
        let written = frame
            .try_write(&mut buf, ())
            .expect("normalizes multiple success");
        let expected: &[u8] = &[
            0x18, 0x20, 0x04, // header
            0x00, // single SUCCESS
        ];
        assert_eq!(&buf[..written], expected);
    }

    #[test]
    fn unsupported_attribute_data_type_is_rejected() {
        let input: &[u8] = &[
            0x18, // frame control: global, server to client
            0x15, // sequence number
            0x01, // Read Attributes Response
            0x00, 0x00, // attribute id
            0x00, // success
            0x48, // array: unsupported until structured types are implemented
        ];

        assert!(ZclFrame::try_read(input, ()).is_err());
    }

    #[test]
    fn default_response_roundtrips() {
        let input: &[u8] = &[
            0x18, // frame control: global, server to client, default response disabled
            0x14, // sequence number
            0x0b, // Default Response
            0x00, // command identifier being responded to: Read Attributes
            0x00, // success
        ];

        let (frame, len) = ZclFrame::try_read(input, ()).expect("default response parses");
        assert_eq!(len, input.len());

        let ZclFramePayload::GeneralCommand(GeneralCommand::DefaultResponse(ref dr)) =
            frame.payload
        else {
            panic!("DefaultResponse expected");
        };
        assert_eq!(dr.command_identifier, 0x00); // Read Attributes
        assert_eq!(dr.status, Status::Success);

        let mut output = [0u8; 8];
        let written = frame
            .try_write(&mut output, ())
            .expect("default response writes");
        assert_eq!(written, input.len());
        assert_eq!(&output[..written], input);
    }

    #[test]
    fn default_response_rejects_unrecognized_status_byte() {
        let input: &[u8] = &[
            0x18, // frame control
            0x14, // sequence number
            0x0b, // Default Response
            0x02, // command identifier: Write Attributes
            0x7d, // unrecognized status byte
        ];

        assert!(ZclFrame::try_read(input, ()).is_err());
    }

    #[test]
    fn read_attribute_response_failure_record_roundtrips() {
        let input: &[u8] = &[
            0x18, // frame control: global, server to client
            0x16, // sequence number
            0x01, // Read Attributes Response
            0x00, 0x00, // attribute id: ZCLVersion
            0x86, // UNSUPPORTED_ATTRIBUTE — no data type or value follows
        ];

        let (frame, len) = ZclFrame::try_read(input, ()).expect("failure record parses");
        assert_eq!(len, input.len());

        let ZclFramePayload::GeneralCommand(GeneralCommand::ReadAttributesResponse(ref records)) =
            frame.payload
        else {
            panic!("ReadAttributesResponse expected");
        };
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].attribute_id, 0x0000);
        assert_eq!(records[0].status, Status::UnsupportedAttribute);
        assert!(records[0].value.is_none());

        let mut output = [0u8; 16];
        let written = frame
            .try_write(&mut output, ())
            .expect("failure record writes");
        assert_eq!(written, input.len());
        assert_eq!(&output[..written], input);
    }

    #[test]
    fn read_attribute_response_rejects_inconsistent_status_value_combinations() {
        let mut buf = [0u8; 16];

        // success status requires a value on write
        let no_value = ReadAttributeResponse {
            attribute_id: 0x0000,
            status: Status::Success,
            value: None,
        };
        assert!(no_value.try_write(&mut buf, ()).is_err());

        // failure status must not carry a value on write
        let spurious_value = ReadAttributeResponse {
            attribute_id: 0x0000,
            status: Status::UnsupportedAttribute,
            value: Some(ZclDataType::UnsignedInt(UnsignedN::Uint8(0))),
        };
        assert!(spurious_value.try_write(&mut buf, ()).is_err());
    }

    #[test]
    fn status_try_read_canonical_bytes() {
        let cases: &[(u8, Status)] = &[
            (0x00, Status::Success),
            (0x01, Status::Failure),
            (0x7e, Status::NotAuthorized),
            (0x7f, Status::Reserved),
            (0x80, Status::MalformedCommand),
            (0x81, Status::UnsupCommand),
            (0x82, Status::UnsupCommand),
            (0x83, Status::UnsupCommand),
            (0x84, Status::UnsupCommand),
            (0x85, Status::InvalidField),
            (0x86, Status::UnsupportedAttribute),
            (0x87, Status::InvalidValue),
            (0x88, Status::ReadOnly),
            (0x89, Status::InsufficientSpace),
            (0x8b, Status::NotFound),
            (0x8c, Status::UnreportableAttribute),
            (0x8d, Status::InvalidDataType),
            (0x8e, Status::InvalidSelector),
            (0x92, Status::ReservedInconsistent),
            (0x94, Status::Timeout),
            (0x95, Status::Abort),
            (0x96, Status::InvalidImage),
            (0x97, Status::WaitForData),
            (0x98, Status::NoImageAvailable),
            (0x99, Status::RequireMoreImage),
            (0x9a, Status::NotificationPending),
            (0xc2, Status::ReservedCalibration),
            (0xc3, Status::UnsupportedCluster),
            // 0x8a (DuplicateExists) and 0xc4 (LimitReached) substitute to Success.
            (0x8a, Status::Success),
            (0xc4, Status::Success),
            // 0x8f (WriteOnly) substitutes to NotAuthorized.
            (0x8f, Status::NotAuthorized),
            // 0x90 (InconsistentStartupState), 0x91 (DefinedOutOfBand), 0x93 (ActionDenied),
            // 0xc0 (HardwareFailure), 0xc1 (SoftwareFailure) all substitute to Failure.
            (0x90, Status::Failure),
            (0x91, Status::Failure),
            (0x93, Status::Failure),
            (0xc0, Status::Failure),
            (0xc1, Status::Failure),
        ];
        for &(byte, expected) in cases {
            let (status, n) = Status::try_read(&[byte], ())
                .unwrap_or_else(|_| panic!("byte 0x{byte:02x} should parse"));
            assert_eq!(status, expected, "byte 0x{byte:02x}");
            assert_eq!(n, 1);
        }
    }

    #[test]
    fn status_try_read_unknown_bytes_are_errors() {
        for byte in [0x02u8, 0x7d, 0x9b, 0xbf, 0xfe, 0xff] {
            assert!(
                Status::try_read(&[byte], ()).is_err(),
                "byte 0x{byte:02x} should be an error"
            );
        }
    }

    #[test]
    fn status_try_read_empty_slice_is_error() {
        assert!(Status::try_read(&[], ()).is_err());
    }

    #[allow(deprecated)]
    #[test]
    fn status_try_write_encodes_expected_byte() {
        let cases: &[(Status, u8)] = &[
            // non-deprecated variants encode as their discriminant
            (Status::Success, 0x00),
            (Status::Failure, 0x01),
            (Status::NotAuthorized, 0x7e),
            (Status::MalformedCommand, 0x80),
            (Status::UnsupCommand, 0x81),
            (Status::UnsupportedAttribute, 0x86),
            (Status::Timeout, 0x94),
            (Status::UnsupportedCluster, 0xc3),
            // deprecated -> UnsupCommand (0x81)
            (Status::UnsupGeneralCommand, 0x81),
            (Status::UnsupManufClusterCommand, 0x81),
            (Status::UnsupManufGeneralCommand, 0x81),
            // deprecated -> Success (0x00)
            (Status::DuplicateExists, 0x00),
            (Status::LimitReached, 0x00),
            // deprecated -> NotAuthorized (0x7e)
            (Status::WriteOnly, 0x7e),
            // deprecated -> Failure (0x01)
            (Status::InconsistentStartupState, 0x01),
            (Status::DefinedOutOfBand, 0x01),
            (Status::ActionDenied, 0x01),
            (Status::HardwareFailure, 0x01),
            (Status::SoftwareFailure, 0x01),
        ];
        let mut buf = [0u8; 2];
        for &(variant, expected_byte) in cases {
            let n = variant
                .try_write(&mut buf, ())
                .unwrap_or_else(|_| panic!("{variant:?} should write"));
            assert_eq!(n, 1);
            assert_eq!(buf[0], expected_byte, "{variant:?}");
        }
    }

    #[test]
    fn status_try_write_unknown_is_error() {
        let mut buf = [0u8; 2];
        assert!(Status::Unknown.try_write(&mut buf, ()).is_err());
    }

    #[test]
    fn write_attribute_roundtrips() {
        let input: &[u8] = &[
            0x01, 0x00, // attribute id
            0x10, // boolean type
            0x01, // true
        ];

        let (attr, n) = WriteAttribute::try_read(input, ()).expect("WriteAttribute parses");
        assert_eq!(n, input.len());
        assert_eq!(attr.attribute_id, 0x0001);
        assert_eq!(attr.value, ZclDataType::Bool(true));

        let mut buf = [0u8; 8];
        let written = attr.try_write(&mut buf, ()).expect("WriteAttribute writes");
        assert_eq!(written, input.len());
        assert_eq!(&buf[..written], input);
    }

    #[test]
    fn write_attribute_status_success_with_attribute_id_is_error() {
        let mut buf = [0u8; 8];
        let record = WriteAttributeStatus {
            status: Status::Success,
            attribute_id: Some(0x0001),
        };
        assert!(record.try_write(&mut buf, ()).is_err());
    }

    #[test]
    fn write_attribute_status_failure_without_attribute_id_is_error() {
        let mut buf = [0u8; 8];
        let record = WriteAttributeStatus {
            status: Status::UnsupportedAttribute,
            attribute_id: None,
        };
        assert!(record.try_write(&mut buf, ()).is_err());
    }

    #[test]
    fn attribute_report_roundtrips() {
        let input: &[u8] = &[
            0x00, 0x00, // attribute id
            0x29, 0xab, 0x03, // Int16 = 939
        ];

        let (report, n) = AttributeReport::try_read(input, ()).expect("AttributeReport parses");
        assert_eq!(n, input.len());
        assert_eq!(report.attribute_id, 0x0000);
        assert_eq!(report.value, ZclDataType::SignedInt(SignedN::Int16(939)));

        let mut buf = [0u8; 8];
        let written = report
            .try_write(&mut buf, ())
            .expect("AttributeReport writes");
        assert_eq!(written, input.len());
        assert_eq!(&buf[..written], input);
    }

    #[test]
    fn default_response_direct_roundtrips() {
        let input: &[u8] = &[0x02, 0x86]; // command_id=2, UnsupportedAttribute

        let (dr, n) = DefaultResponse::try_read(input, ()).expect("DefaultResponse parses");
        assert_eq!(n, 2);
        assert_eq!(dr.command_identifier, 0x02);
        assert_eq!(dr.status, Status::UnsupportedAttribute);

        let mut buf = [0u8; 4];
        let written = dr.try_write(&mut buf, ()).expect("DefaultResponse writes");
        assert_eq!(written, 2);
        assert_eq!(&buf[..written], input);
    }

    #[test]
    fn default_response_rejects_unknown_status_byte_on_read() {
        let input: &[u8] = &[0x00, 0x02]; // command_id=0, 0x02 is unknown
        assert!(DefaultResponse::try_read(input, ()).is_err());
    }
}
