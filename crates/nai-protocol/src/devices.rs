use serde::{Deserialize, Serialize};

/// Logical devices with independently selectable guest-visible behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Device {
    Display,
    Gpu,
    Audio,
    Camera,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DevicePolicy {
    Required,
    #[default]
    Default,
    Optional,
}

impl DevicePolicy {
    fn is_default(&self) -> bool {
        *self == Self::Default
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSpec {
    #[serde(rename = "type")]
    pub device: Device,
    #[serde(default, skip_serializing_if = "DevicePolicy::is_default")]
    pub policy: DevicePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<u32>,
    /// Guest microphone (default off) and speaker (default on).
    #[serde(
        default,
        deserialize_with = "audio_flag",
        skip_serializing_if = "Option::is_none"
    )]
    pub input: Option<bool>,
    #[serde(
        default,
        deserialize_with = "audio_flag",
        skip_serializing_if = "Option::is_none"
    )]
    pub output: Option<bool>,
    /// VirtIO GPU 2D scanout does not imply GPU acceleration.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub virtio_gpu_2d: bool,
}

fn audio_flag<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(de).map(Some)
}

impl DeviceSpec {
    pub fn new(device: Device) -> Self {
        Self {
            device,
            policy: DevicePolicy::Default,
            input: None,
            output: None,
            width: None,
            height: None,
            scale: None,
            virtio_gpu_2d: false,
        }
    }
}

/// Canonical order keeps manifests and snapshot comparisons independent of JSON array order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<DeviceSpec>")]
pub struct Devices(Vec<DeviceSpec>);

impl TryFrom<Vec<DeviceSpec>> for Devices {
    type Error = String;

    fn try_from(mut specs: Vec<DeviceSpec>) -> Result<Self, String> {
        specs.sort_by_key(|s| s.device);
        for pair in specs.windows(2) {
            if pair[0].device == pair[1].device {
                return Err(format!("duplicate device {:?}", pair[0].device));
            }
        }
        for spec in &mut specs {
            if spec.device == Device::Audio {
                if spec.input != Some(true) && spec.output == Some(false) {
                    return Err("audio requires input or output".into());
                }
                // Normalize explicit defaults for image, warm-cache and snapshot comparisons.
                spec.input = spec.input.filter(|v| *v);
                spec.output = spec.output.filter(|v| !*v);
            } else if spec.input.is_some() || spec.output.is_some() {
                return Err("input and output are audio-only fields".into());
            }
            if spec.device != Device::Display
                && (spec.width.is_some()
                    || spec.height.is_some()
                    || spec.scale.is_some()
                    || spec.virtio_gpu_2d)
            {
                return Err(format!("display geometry on {:?}", spec.device));
            }
            if spec.width == Some(0)
                || spec.height == Some(0)
                || !matches!(spec.scale, None | Some(1 | 2))
            {
                return Err("invalid display geometry or scale".into());
            }
        }
        Ok(Self(specs))
    }
}

impl Devices {
    /// Compare effective geometry independently of omitted defaults.
    pub fn canonical(&self) -> Self {
        let mut devices = self.clone();
        if let Some(display) = devices.0.iter_mut().find(|d| d.device == Device::Display) {
            let (width, height) = self.display_size();
            display.width = Some(width);
            display.height = Some(height);
            display.scale = Some(if self.hidpi() { 2 } else { 1 });
        }
        devices
    }

    pub fn vphone() -> Self {
        Self(vec![
            DeviceSpec::new(Device::Display),
            DeviceSpec::new(Device::Gpu),
            DeviceSpec::new(Device::Audio),
        ])
    }

    pub fn desktop() -> Self {
        Self(vec![
            DeviceSpec::new(Device::Display),
            DeviceSpec::new(Device::Gpu),
            DeviceSpec::new(Device::Audio),
            DeviceSpec::new(Device::Camera),
        ])
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, device: Device) -> Option<&DeviceSpec> {
        self.0.iter().find(|s| s.device == device)
    }

    pub fn has(&self, device: Device) -> bool {
        self.get(device)
            .is_some_and(|s| s.policy != DevicePolicy::Optional)
    }

    pub fn display(&self) -> bool {
        self.has(Device::Display)
    }

    pub fn display_size(&self) -> (u32, u32) {
        let display = self.get(Device::Display);
        (
            display.and_then(|d| d.width).unwrap_or(1280),
            display.and_then(|d| d.height).unwrap_or(800),
        )
    }

    pub fn virtio_gpu_2d(&self) -> bool {
        self.display() && self.get(Device::Display).is_some_and(|d| d.virtio_gpu_2d)
    }

    pub fn hidpi(&self) -> bool {
        self.get(Device::Display).and_then(|d| d.scale) == Some(2)
    }

    pub fn configure_display(
        &mut self,
        size: Option<(u32, u32)>,
        hidpi: bool,
    ) -> Result<(), String> {
        if size.is_none() && !hidpi {
            return Ok(());
        }
        let display = self
            .0
            .iter_mut()
            .find(|d| d.device == Device::Display)
            .ok_or("display options require an enabled display")?;
        if let Some((width, height)) = size {
            if width == 0 || height == 0 {
                return Err("invalid display geometry".into());
            }
            display.width = Some(width);
            display.height = Some(height);
        }
        if hidpi {
            display.scale = Some(2);
        }
        Ok(())
    }

    pub fn as_str(&self) -> &'static str {
        if self.display() {
            "gui"
        } else {
            "headless"
        }
    }

    /// Materialize the devices wired into the board, preserving image geometry.
    pub fn resolve_for_machine(
        &self,
        machine: crate::MachineType,
        overrides: &[(Device, bool)],
    ) -> Result<Self, String> {
        if machine != crate::MachineType::Vphone600apV1 {
            return self.resolve(overrides);
        }
        let mut specs = self.0.clone();
        for mut fixed in Self::vphone().0 {
            fixed.policy = DevicePolicy::Required;
            if let Some(d) = specs.iter_mut().find(|s| s.device == fixed.device) {
                d.policy = DevicePolicy::Required;
            } else {
                specs.push(fixed);
            }
        }
        Self::try_from(specs)?.resolve(overrides)
    }

    /// Consume image policy before handing a concrete device set to the VMM.
    pub fn resolve(&self, overrides: &[(Device, bool)]) -> Result<Self, String> {
        for (device, enabled) in overrides {
            if *enabled && self.get(*device).is_none() {
                return Err(format!("image does not declare {device:?}"));
            }
        }
        let mut devices = Vec::new();
        for spec in &self.0 {
            let enabled = overrides
                .iter()
                .find(|(d, _)| *d == spec.device)
                .map_or(spec.policy != DevicePolicy::Optional, |(_, enabled)| {
                    *enabled
                });
            if enabled {
                devices.push(DeviceSpec {
                    policy: DevicePolicy::Default,
                    ..*spec
                });
            } else if spec.policy == DevicePolicy::Required {
                return Err(format!("image requires {:?}", spec.device));
            }
        }
        Ok(Self(devices))
    }

    /// Validate the resolved request before launching a backend. Optional image
    /// capabilities may include devices unavailable on the current machine.
    pub fn validate_for_machine(&self, machine: crate::MachineType) -> Result<(), String> {
        self.validate_resolved()?;
        if machine == crate::MachineType::Vphone600apV1
            && self
                .get(Device::Audio)
                .is_some_and(|a| a.input == Some(true))
        {
            return Err("vphone600ap-v1 only supports audio output".into());
        }
        if machine == crate::MachineType::Vphone600apV1
            && (self.has(Device::Camera) || Self::vphone().0.iter().any(|d| !self.has(d.device)))
        {
            return Err(
                "vphone600ap-v1 requires Display, GPU and Audio and does not support camera input"
                    .into(),
            );
        }
        if self.virtio_gpu_2d() && machine != crate::MachineType::NaiVirtArm64V1 {
            return Err(format!(
                "{machine:?} does not support VirtIO GPU 2D scanout"
            ));
        }
        if machine == crate::MachineType::VmappleV1 && self.display() && !self.has(Device::Gpu) {
            return Err("vmapple-v1 display requires GPU acceleration (PVG)".into());
        }
        if self.has(Device::Gpu) {
            match machine {
                crate::MachineType::NaiVirtArm64V1 => {
                    return Err("nai-virt-arm64-v1 has no accelerated GPU backend".into())
                }
                crate::MachineType::VmappleV1 | crate::MachineType::Vphone600apV1 => {}
            }
        }
        Ok(())
    }

    pub fn validate_resolved(&self) -> Result<(), String> {
        if self.0.iter().any(|s| !s.policy.is_default()) {
            return Err("unresolved device policy in launch configuration".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_support_is_checked_after_selecting_gpu_and_display() {
        use crate::MachineType::{NaiVirtArm64V1, VmappleV1};
        let image: Devices = serde_json::from_str(
            r#"[{"type":"gpu","policy":"optional"},{"type":"display","policy":"optional"}]"#,
        )
        .unwrap();
        for (gpu, display) in [(false, false), (false, true), (true, false), (true, true)] {
            let devices = image
                .resolve(&[(Device::Gpu, gpu), (Device::Display, display)])
                .unwrap();
            assert_eq!(devices.validate_for_machine(NaiVirtArm64V1).is_ok(), !gpu);
            assert_eq!(
                devices.validate_for_machine(VmappleV1).is_ok(),
                gpu || !display
            );
        }
        let reordered: Devices =
            serde_json::from_str(r#"[{"type":"display"},{"type":"gpu"}]"#).unwrap();
        assert_eq!(
            image
                .resolve(&[(Device::Gpu, true), (Device::Display, true)])
                .unwrap(),
            reordered
        );
    }

    #[test]
    fn scanout_is_not_acceleration() {
        let mut d: Devices =
            serde_json::from_str(r#"[{"type":"display","virtio_gpu_2d":true}]"#).unwrap();
        d.configure_display(Some((1920, 1080)), true).unwrap();
        assert_eq!(d.display_size(), (1920, 1080));
        assert!(d.hidpi() && d.virtio_gpu_2d() && !d.has(Device::Gpu));
        assert!(d
            .validate_for_machine(crate::MachineType::NaiVirtArm64V1)
            .is_ok());
        assert!(d
            .validate_for_machine(crate::MachineType::VmappleV1)
            .is_err());
    }

    #[test]
    fn headless_keeps_required_gpu_and_optional_camera_is_opt_in() {
        let image: Devices = serde_json::from_str(r#"[{"type":"gpu","policy":"required"},{"type":"camera","policy":"optional"},{"type":"display"}]"#).unwrap();
        let resolved = image.resolve(&[(Device::Display, false)]).unwrap();
        assert_eq!(
            serde_json::to_value(resolved).unwrap(),
            serde_json::json!([{"type":"gpu"}])
        );
        assert!(image.resolve(&[(Device::Gpu, false)]).is_err());
        assert!(image
            .resolve(&[(Device::Camera, true)])
            .unwrap()
            .has(Device::Camera));
        assert!(image.resolve(&[(Device::Audio, true)]).is_err());
        assert!(serde_json::from_str::<Devices>(r#"[{"type":"gpu"},{"type":"gpu"}]"#).is_err());
    }
}

#[test]
fn audio_direction_contract() {
    let parse = |s: &str| serde_json::from_str::<Devices>(s);
    let default = parse(r#"[{"type":"audio"}]"#).unwrap();
    assert_eq!(
        default,
        parse(r#"[{"type":"audio","input":false,"output":true}]"#).unwrap()
    );
    for invalid in [
        r#"[{"type":"audio","input":false,"output":false}]"#,
        r#"[{"type":"camera","input":false}]"#,
        r#"[{"type":"audio","output":null}]"#,
    ] {
        assert!(parse(invalid).is_err());
    }
    for output in [true, false] {
        let image: Devices = serde_json::from_value(
            serde_json::json!([{"type":"audio","input":true,"output":output,"policy":"optional"}]),
        )
        .unwrap();
        assert!(image.resolve(&[]).unwrap().is_empty());
        let enabled = image.resolve(&[(Device::Audio, true)]).unwrap();
        let audio = enabled.get(Device::Audio).unwrap();
        assert_eq!(audio.input, Some(true));
        assert_eq!(audio.output.unwrap_or(true), output);
        assert_ne!(enabled.canonical(), default.canonical());
        assert_eq!(
            enabled,
            parse(&serde_json::to_string(&enabled).unwrap()).unwrap()
        );
    }
}
