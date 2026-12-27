# OCF Bridging

The bridging feature implements the Bridge of the OCF Bridging Framework
(OCF Bridging Specification, OCF Security Specification clause 15.1): the
devices of other (non-OCF) ecosystems are exposed as Virtual OCF Devices.

## Virtual OCF Device (VOD)

- A VOD is an OCF Device that represents a bridged (non-OCF) device. It has
  its own device index, endpoints, core resources, security resources and
  stored data, and the additional device type `oic.d.virtual`.
- The mapping of the bridged devices to the device indexes and to storage ids
  (VOD mapping list) is stored and loaded when the bridge is added. The stored
  data of a VOD are keyed by its storage id (stored data suffix `_v<id>`) and
  the stored data of the Bridge Device by the suffix `_b`, so they are not
  mixed with the stored data of other devices when the device indexes change.
  Storage ids are not reused while the VOD mapping list is kept. The platform
  data (e.g. the plgd time and the ETags of the platform resources) are always
  keyed by the device index 0, whichever device has the index.
- When a VOD is deleted, its index is not assigned to a new VOD until the stack
  is restarted, so work of the application for the deleted VOD (e.g. a software
  update notification) cannot reach another device. A bridge that deletes and
  adds VODs often uses new indexes (and memory for them) until the restart.
- The stored data of a previous version keyed by the device indexes are moved
  when the bridge is added. The first start of the upgraded application must
  add the devices in the same order as the previous version, so the Bridge
  Device gets its previous index (the move looks for the data of the previous
  version only at the index of the Bridge Device): otherwise another device at
  that index loads the data of the previous Bridge Device. The order can be
  changed after the first start. The data at the index of the Bridge Device are
  moved only if the VOD mapping list of the previous version is stored there,
  so a Bridge Device of a previous version without VODs must be onboarded
  again. If the data cannot be moved, adding the bridge fails and the move is
  repeated at the next start. The VOD mapping list of the previous version is
  kept until the moved list is stored, so the move is repeated also if storing
  the list is interrupted.
- If the stored VOD mapping list exists but it cannot be read or parsed, or
  it is missing and the list kept for an unfinished move cannot be read,
  adding the bridge fails (the stored identities of the VODs would be lost).
  An empty stored list is handled as a missing list, and a readable list kept
  for an unfinished move is used instead of an unreadable stored list (the
  move is finished). So a failing start does not detect every lost list (e.g.
  an interrupted storing can leave an empty list).
- To start the bridge again, the stored lists (`vod_map` and `vod_map_mig` of
  the Bridge Device) must be repaired or deleted. If they are deleted, the VODs
  get new device indexes and the storage ids start again at 1: the stored data
  of a reused storage id (e.g. the ownership, credentials and ACLs of an
  earlier VOD) are erased when a new VOD gets it, so the VODs must be onboarded
  again. The stored list of VODs (`vodlist`, the `oic.r.vodlist` resource) is
  not deleted with them: an entry of an earlier VOD is removed when a new VOD
  gets its storage id, until then it stays listed. If the move of the data of
  a previous version is not finished, the device stores of the previous
  version must be deleted too (or the storage restored from a backup),
  otherwise a device that gets such an index loads them: the stores `doxm`,
  `u_ids`, `pstat`, `cred`, `acl`, `sp`, `ael`, `sdi`, `keypair`, `sw`,
  `etag`, `cloud` and `IDD` with the suffix `_<index>` (e.g. `doxm_2`) of the
  index of the Bridge Device and of each VOD of the previous version, and
  `vod_map` and `vodlist` with the suffix `_<index>` of the Bridge Device (the
  lists of the previous version, a stored `vod_map_<index>` restarts the move).
  The stores of other devices and the platform data must be kept. A migrated
  VOD with an ecosystem name that is not accepted by this version cannot be
  added again after it is deleted.
- The data of a previous version are moved to storage ids: a previous version
  cannot read the moved data, so going back to it needs a backup of the
  storage made before the upgrade.
- An entry of the list of VODs stored by a previous version (without a storage
  id) is listed by `oic.r.vodlist` when its owned VOD is added; the entry of a
  VOD that became unowned (its device id changed) is not listed.
- An entry of the VOD mapping list stored by a previous version that cannot be
  loaded (e.g. its index is used by another entry) makes adding the bridge
  fail: its data stored with its index would be loaded by another device at the
  index. The ecosystem name of such an entry is not checked (a previous version
  did not check it), also after the entry is moved to a storage id.
- The VOD mapping list is stored as a copy (`vod_map_mig`) first, so an
  interrupted storing of the list does not lose it (the copy is loaded at the
  next start). If storing the list fails, the copy is not replaced until the
  list is stored (a retried change stores the list first).

## Bridge Device

- The Bridge Device has the device type `oic.d.bridge` and the
  `oic.r.vodlist` resource (`/bridge/vodlist`). Only one bridge is supported.
- The `oic.r.vodlist` resource supports `oic.if.r` and `oic.if.baseline`, it
  is observable and it is exposed only on the secure endpoints of the bridge.
- The `vods` property contains all owned VODs created since the last hardware
  reset, regardless of whether they are online. A VOD is added to the list
  when it becomes owned and removed when it becomes unowned or when it is
  deleted. The list is stored, so after a restart it contains also the owned
  VODs that were not added yet. A VOD that became unowned while the stored
  list was not updated is removed from the list when it is added again.

```json
"vods": [
  { "n": "Light 1", "di": "<uuid of the VOD>", "econame": "Zigbee" }
]
```

`econame` is one of `BLE`, `oneM2M`, `UPlus`, `Zigbee`, `Z-Wave`, `EnOcean`,
`AllJoyn` and `LWM2M`.

## VODs and the ownership of the Bridge

- An unowned VOD does not accept any requests (including discovery) while the
  bridge is unowned: its connectivity is initialized only when the bridge or
  the VOD itself is owned.
- When the bridge becomes owned, the unowned VODs become accessible in RFOTM.
- When the bridge becomes unowned, the unowned VODs are reset and
  disconnected. The owned VODs are not changed and continue to work as normal
  devices.

## Enable the bridging feature

- CMake (enables dynamic allocation)

  ```console
  cmake -DOC_BRIDGE_ENABLED=ON ...
  ```

- Makefile (port/linux)

  ```console
  make BRIDGE=1
  ```

The bridging feature requires a server and a client build with dynamic
allocation (`OC_HAS_FEATURE_BRIDGE`).

A build without security (`OC_SECURITY`) is meant only for development: all
devices are treated as owned, so every VOD is connected and listed in
`oic.r.vodlist` as soon as it is added. Such a bridge does not conform to the
OCF Security Specification.

## API

The API is declared in [oc_bridge.h](../../include/oc_bridge.h):

- `oc_bridge_add_bridge_device()` adds the Bridge Device. It must be called
  from the `init` callback of the application.
- `oc_bridge_add_virtual_device()` adds a VOD for a bridged device (after
  `oc_main_init`). A bridged device is identified by its identifier and its
  econame; if the VOD exists, it is brought online and its index is returned.
- `oc_bridge_remove_virtual_device()` takes a VOD offline (the bridged device
  is not reachable): its connectivity is shut down, the device, its resources
  and its stored data are kept. `oc_bridge_add_vod()` brings it online again.
- `oc_bridge_delete_virtual_device()` resets the VOD, removes the device and
  its VOD mapping entry. A new VOD added for the same bridged device is a new
  unowned device.
- `oc_bridge_get_virtual_device_index()`, `oc_bridge_get_vod_mapping_info()`,
  `oc_bridge_get_vod()` and `oc_bridge_get_vod_list()` query the VODs.

## Sample

[dummy_bridge_linux.c](../dummy_bridge_linux.c) exposes five dummy lights as
VODs. The lights can be discovered (added), disconnected (removed), reset and
deleted from the command line menu.
