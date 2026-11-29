package snmp

// Scalars read with one GET.
const (
	oSysDescr    = ".1.3.6.1.2.1.1.1.0"
	oSysObjectID = ".1.3.6.1.2.1.1.2.0"
	oSysUpTime   = ".1.3.6.1.2.1.1.3.0"
	oSysContact  = ".1.3.6.1.2.1.1.4.0"
	oSysName     = ".1.3.6.1.2.1.1.5.0"
	oSysLocation = ".1.3.6.1.2.1.1.6.0"
	oSysServices = ".1.3.6.1.2.1.1.7.0"

	oIPForwarding = ".1.3.6.1.2.1.4.1.0"
	oHrMemorySize = ".1.3.6.1.2.1.25.2.2.0" // KiB

	oBridgeAddress = ".1.3.6.1.2.1.17.1.1.0"

	oLldpLocChassisSubtype = ".1.0.8802.1.1.2.1.3.1.0"
	oLldpLocChassisID      = ".1.0.8802.1.1.2.1.3.2.0"
	oLldpLocSysName        = ".1.0.8802.1.1.2.1.3.3.0"

	oBgpLocalAs    = ".1.3.6.1.2.1.15.2.0"
	oBgpIdentifier = ".1.3.6.1.2.1.15.4.0"

	oOspfRouterID  = ".1.3.6.1.2.1.14.1.1.0"
	oOspfAdminStat = ".1.3.6.1.2.1.14.1.2.0"

	oInetCidrRouteNumber = ".1.3.6.1.2.1.4.24.6.0"
	oIPCidrRouteNumber   = ".1.3.6.1.2.1.4.24.3.0"

	// MIKROTIK-MIB.
	oMtxrSerial          = ".1.3.6.1.4.1.14988.1.1.7.3.0"
	oMtxrFirmware        = ".1.3.6.1.4.1.14988.1.1.7.4.0"
	oMtxrFirmwareUpgrade = ".1.3.6.1.4.1.14988.1.1.7.7.0"
	oMtxrBoardName       = ".1.3.6.1.4.1.14988.1.1.7.8.0"
	oMtxrVersion         = ".1.3.6.1.4.1.14988.1.1.4.4.0"
)

var scalars = []string{
	oSysDescr, oSysObjectID, oSysUpTime, oSysContact, oSysName, oSysLocation, oSysServices,
	oIPForwarding, oHrMemorySize, oBridgeAddress,
	oLldpLocChassisSubtype, oLldpLocChassisID, oLldpLocSysName,
	oBgpLocalAs, oBgpIdentifier, oOspfRouterID, oOspfAdminStat,
	oInetCidrRouteNumber, oIPCidrRouteNumber,
}

// Time scalars, read in their own GET: HOST-RESOURCES-MIB hrSystemDate
// and the NTPv4-MIB (RFC 5907) ntpEntStatus group.
const (
	oHrSystemDate             = ".1.3.6.1.2.1.25.1.2.0"
	oNtpEntStatusCurrentMode  = ".1.3.6.1.2.1.197.1.2.1.0"
	oNtpEntStatusStratum      = ".1.3.6.1.2.1.197.1.2.2.0"
	oNtpEntStatusActiveRefID  = ".1.3.6.1.2.1.197.1.2.3.0"
	oNtpEntStatusActiveRefNm  = ".1.3.6.1.2.1.197.1.2.4.0"
	oNtpEntStatusActiveOffset = ".1.3.6.1.2.1.197.1.2.5.0"
)

var timeScalars = []string{
	oHrSystemDate, oNtpEntStatusCurrentMode, oNtpEntStatusStratum,
	oNtpEntStatusActiveRefID, oNtpEntStatusActiveRefNm, oNtpEntStatusActiveOffset,
}

// vendorScalars are read when sysObjectID names the vendor.
var vendorScalars = map[int][]string{
	entMikroTik: {oMtxrSerial, oMtxrFirmware, oMtxrFirmwareUpgrade, oMtxrBoardName, oMtxrVersion},
}

// table is a MIB table read column by column. When the first column is
// empty the agent lacks the table, and the other columns are not asked
// for.
type table struct {
	name string
	cols []string
	// routes marks route tables, which are capped by max_routes.
	routes bool
	vendor int // read only on this vendor's devices
}

// Table columns.
const (
	// ENTITY-MIB entPhysicalEntry.
	cEntDescr     = ".1.3.6.1.2.1.47.1.1.1.1.2"
	cEntClass     = ".1.3.6.1.2.1.47.1.1.1.1.5"
	cEntName      = ".1.3.6.1.2.1.47.1.1.1.1.7"
	cEntHwRev     = ".1.3.6.1.2.1.47.1.1.1.1.8"
	cEntFwRev     = ".1.3.6.1.2.1.47.1.1.1.1.9"
	cEntSwRev     = ".1.3.6.1.2.1.47.1.1.1.1.10"
	cEntSerial    = ".1.3.6.1.2.1.47.1.1.1.1.11"
	cEntMfgName   = ".1.3.6.1.2.1.47.1.1.1.1.12"
	cEntModelName = ".1.3.6.1.2.1.47.1.1.1.1.13"

	// IF-MIB ifEntry.
	cIfDescr       = ".1.3.6.1.2.1.2.2.1.2"
	cIfType        = ".1.3.6.1.2.1.2.2.1.3"
	cIfMtu         = ".1.3.6.1.2.1.2.2.1.4"
	cIfSpeed       = ".1.3.6.1.2.1.2.2.1.5"
	cIfPhysAddress = ".1.3.6.1.2.1.2.2.1.6"
	cIfAdminStatus = ".1.3.6.1.2.1.2.2.1.7"
	cIfOperStatus  = ".1.3.6.1.2.1.2.2.1.8"
	cIfInUcast     = ".1.3.6.1.2.1.2.2.1.11"
	cIfInDiscards  = ".1.3.6.1.2.1.2.2.1.13"
	cIfInErrors    = ".1.3.6.1.2.1.2.2.1.14"
	cIfOutUcast    = ".1.3.6.1.2.1.2.2.1.17"
	cIfOutDiscards = ".1.3.6.1.2.1.2.2.1.19"
	cIfOutErrors   = ".1.3.6.1.2.1.2.2.1.20"

	// IF-MIB ifXEntry.
	cIfName        = ".1.3.6.1.2.1.31.1.1.1.1"
	cIfHCInOctets  = ".1.3.6.1.2.1.31.1.1.1.6"
	cIfHCInUcast   = ".1.3.6.1.2.1.31.1.1.1.7"
	cIfHCInMcast   = ".1.3.6.1.2.1.31.1.1.1.8"
	cIfHCInBcast   = ".1.3.6.1.2.1.31.1.1.1.9"
	cIfHCOutOctets = ".1.3.6.1.2.1.31.1.1.1.10"
	cIfHCOutUcast  = ".1.3.6.1.2.1.31.1.1.1.11"
	cIfHCOutMcast  = ".1.3.6.1.2.1.31.1.1.1.12"
	cIfHCOutBcast  = ".1.3.6.1.2.1.31.1.1.1.13"
	cIfHighSpeed   = ".1.3.6.1.2.1.31.1.1.1.15"
	cIfAlias       = ".1.3.6.1.2.1.31.1.1.1.18"

	// IF-MIB ifStackStatus, indexed higher.lower.
	cIfStackStatus = ".1.3.6.1.2.1.31.1.2.1.3"

	// EtherLike-MIB dot3StatsDuplexStatus.
	cDot3Duplex = ".1.3.6.1.2.1.10.7.2.1.19"

	// IP-MIB ipAddrTable (IPv4), indexed by address.
	cIPAdEntIfIndex = ".1.3.6.1.2.1.4.20.1.2"
	cIPAdEntNetMask = ".1.3.6.1.2.1.4.20.1.3"
	// IP-MIB ipAddressTable (v4 and v6), indexed type.len.address.
	cIPAddressIfIndex = ".1.3.6.1.2.1.4.34.1.3"
	cIPAddressType    = ".1.3.6.1.2.1.4.34.1.4"
	cIPAddressPrefix  = ".1.3.6.1.2.1.4.34.1.5"
	cIPAddressOrigin  = ".1.3.6.1.2.1.4.34.1.6"

	// IP-MIB ipNetToPhysicalTable, indexed ifIndex.type.len.address.
	cIPNetToPhysPhys  = ".1.3.6.1.2.1.4.35.1.4"
	cIPNetToPhysType  = ".1.3.6.1.2.1.4.35.1.6"
	cIPNetToPhysState = ".1.3.6.1.2.1.4.35.1.7"
	// RFC1213 ipNetToMediaTable, indexed ifIndex.address.
	cIPNetToMediaPhys = ".1.3.6.1.2.1.4.22.1.2"
	cIPNetToMediaType = ".1.3.6.1.2.1.4.22.1.4"

	// IP-FORWARD-MIB inetCidrRouteTable.
	cInetCidrRouteIfIndex = ".1.3.6.1.2.1.4.24.7.1.7"
	cInetCidrRouteType    = ".1.3.6.1.2.1.4.24.7.1.8"
	cInetCidrRouteProto   = ".1.3.6.1.2.1.4.24.7.1.9"
	cInetCidrRouteMetric1 = ".1.3.6.1.2.1.4.24.7.1.12"
	// IP-FORWARD-MIB ipCidrRouteTable (IPv4, deprecated).
	cIPCidrRouteIfIndex = ".1.3.6.1.2.1.4.24.4.1.5"
	cIPCidrRouteType    = ".1.3.6.1.2.1.4.24.4.1.6"
	cIPCidrRouteProto   = ".1.3.6.1.2.1.4.24.4.1.7"
	cIPCidrRouteMetric1 = ".1.3.6.1.2.1.4.24.4.1.11"

	// BRIDGE-MIB.
	cBasePortIfIndex = ".1.3.6.1.2.1.17.1.4.1.2"
	cStpPortState    = ".1.3.6.1.2.1.17.2.15.1.3"
	cTpFdbPort       = ".1.3.6.1.2.1.17.4.3.1.2"
	cTpFdbStatus     = ".1.3.6.1.2.1.17.4.3.1.3"

	// Q-BRIDGE-MIB.
	cQFdbPort             = ".1.3.6.1.2.1.17.7.1.2.2.1.2"
	cQFdbStatus           = ".1.3.6.1.2.1.17.7.1.2.2.1.3"
	cQVlanFdbID           = ".1.3.6.1.2.1.17.7.1.4.2.1.3"
	cQVlanCurrentEgress   = ".1.3.6.1.2.1.17.7.1.4.2.1.4"
	cQVlanCurrentUntagged = ".1.3.6.1.2.1.17.7.1.4.2.1.5"
	cQVlanStaticName      = ".1.3.6.1.2.1.17.7.1.4.3.1.1"
	cQVlanStaticEgress    = ".1.3.6.1.2.1.17.7.1.4.3.1.2"
	cQVlanStaticUntagged  = ".1.3.6.1.2.1.17.7.1.4.3.1.4"
	cQPvid                = ".1.3.6.1.2.1.17.7.1.4.5.1.1"

	// LLDP-MIB.
	cLldpLocPortIDSubtype = ".1.0.8802.1.1.2.1.3.7.1.2"
	cLldpLocPortID        = ".1.0.8802.1.1.2.1.3.7.1.3"
	cLldpLocPortDesc      = ".1.0.8802.1.1.2.1.3.7.1.4"
	cLldpRemChassisSub    = ".1.0.8802.1.1.2.1.4.1.1.4"
	cLldpRemChassisID     = ".1.0.8802.1.1.2.1.4.1.1.5"
	cLldpRemPortIDSubtype = ".1.0.8802.1.1.2.1.4.1.1.6"
	cLldpRemPortID        = ".1.0.8802.1.1.2.1.4.1.1.7"
	cLldpRemPortDesc      = ".1.0.8802.1.1.2.1.4.1.1.8"
	cLldpRemSysName       = ".1.0.8802.1.1.2.1.4.1.1.9"
	cLldpRemSysDesc       = ".1.0.8802.1.1.2.1.4.1.1.10"
	cLldpRemCapSupported  = ".1.0.8802.1.1.2.1.4.1.1.11"
	cLldpRemCapEnabled    = ".1.0.8802.1.1.2.1.4.1.1.12"
	cLldpRemManAddrIf     = ".1.0.8802.1.1.2.1.4.2.1.3"

	// CISCO-CDP-MIB cdpCacheTable, indexed ifIndex.deviceIndex.
	cCdpAddressType  = ".1.3.6.1.4.1.9.9.23.1.2.1.1.3"
	cCdpAddress      = ".1.3.6.1.4.1.9.9.23.1.2.1.1.4"
	cCdpVersion      = ".1.3.6.1.4.1.9.9.23.1.2.1.1.5"
	cCdpDeviceID     = ".1.3.6.1.4.1.9.9.23.1.2.1.1.6"
	cCdpDevicePort   = ".1.3.6.1.4.1.9.9.23.1.2.1.1.7"
	cCdpPlatform     = ".1.3.6.1.4.1.9.9.23.1.2.1.1.8"
	cCdpCapabilities = ".1.3.6.1.4.1.9.9.23.1.2.1.1.9"

	// BGP4-MIB bgpPeerTable, indexed by remote address.
	cBgpPeerIdentifier  = ".1.3.6.1.2.1.15.3.1.1"
	cBgpPeerState       = ".1.3.6.1.2.1.15.3.1.2"
	cBgpPeerAdminStatus = ".1.3.6.1.2.1.15.3.1.3"
	cBgpPeerLocalAddr   = ".1.3.6.1.2.1.15.3.1.5"
	cBgpPeerRemoteAs    = ".1.3.6.1.2.1.15.3.1.9"
	cBgpPeerEstTime     = ".1.3.6.1.2.1.15.3.1.16"

	// OSPF-MIB.
	cOspfAreaID       = ".1.3.6.1.2.1.14.2.1.1"
	cOspfAreaImport   = ".1.3.6.1.2.1.14.2.1.3"
	cOspfAreaLsaCount = ".1.3.6.1.2.1.14.2.1.7"
	cOspfIfAreaID     = ".1.3.6.1.2.1.14.7.1.3"
	cOspfIfType       = ".1.3.6.1.2.1.14.7.1.4"
	cOspfIfAdminStat  = ".1.3.6.1.2.1.14.7.1.5"
	cOspfIfPriority   = ".1.3.6.1.2.1.14.7.1.6"
	cOspfIfState      = ".1.3.6.1.2.1.14.7.1.12"
	cOspfIfDR         = ".1.3.6.1.2.1.14.7.1.13"
	cOspfIfBDR        = ".1.3.6.1.2.1.14.7.1.14"
	cOspfIfMetric     = ".1.3.6.1.2.1.14.8.1.4"
	cOspfNbrRtrID     = ".1.3.6.1.2.1.14.10.1.3"
	cOspfNbrPriority  = ".1.3.6.1.2.1.14.10.1.5"
	cOspfNbrState     = ".1.3.6.1.2.1.14.10.1.6"
	cOspfNbrEvents    = ".1.3.6.1.2.1.14.10.1.7"

	// IEEE8023-LAG-MIB dot3adAggPortTable, indexed by port ifIndex.
	cLagPortActorSystemID   = ".1.2.840.10006.300.43.1.2.1.1.2"
	cLagPortActorOperKey    = ".1.2.840.10006.300.43.1.2.1.1.4"
	cLagPortPartnerSystemID = ".1.2.840.10006.300.43.1.2.1.1.8"
	cLagPortPartnerOperKey  = ".1.2.840.10006.300.43.1.2.1.1.10"
	cLagPortAttachedAggID   = ".1.2.840.10006.300.43.1.2.1.1.12"
	cLagPortSelectedAggID   = ".1.2.840.10006.300.43.1.2.1.1.11"
	cLagPortActorOperState  = ".1.2.840.10006.300.43.1.2.1.1.20"

	// HOST-RESOURCES-MIB.
	cHrProcessorLoad   = ".1.3.6.1.2.1.25.3.3.1.2"
	cHrStorageType     = ".1.3.6.1.2.1.25.2.3.1.2"
	cHrStorageDescr    = ".1.3.6.1.2.1.25.2.3.1.3"
	cHrStorageUnits    = ".1.3.6.1.2.1.25.2.3.1.4"
	cHrStorageSize     = ".1.3.6.1.2.1.25.2.3.1.5"
	cHrStorageUsed     = ".1.3.6.1.2.1.25.2.3.1.6"
	hrStorageRAM       = ".1.3.6.1.2.1.25.2.1.2"
	hrStorageFixedDisk = ".1.3.6.1.2.1.25.2.1.4"
	hrStorageFlash     = ".1.3.6.1.2.1.25.2.1.9"

	// ENTITY-SENSOR-MIB entPhySensorTable, indexed by entPhysicalIndex.
	cSensorType      = ".1.3.6.1.2.1.99.1.1.1.1"
	cSensorScale     = ".1.3.6.1.2.1.99.1.1.1.2"
	cSensorPrecision = ".1.3.6.1.2.1.99.1.1.1.3"
	cSensorValue     = ".1.3.6.1.2.1.99.1.1.1.4"
	cSensorStatus    = ".1.3.6.1.2.1.99.1.1.1.5"

	// MIKROTIK-MIB mtxrGaugeTable.
	cMtxrGaugeName  = ".1.3.6.1.4.1.14988.1.1.3.100.1.2"
	cMtxrGaugeValue = ".1.3.6.1.4.1.14988.1.1.3.100.1.3"
	cMtxrGaugeUnit  = ".1.3.6.1.4.1.14988.1.1.3.100.1.4"
)

// tables are read in this order, one request at a time. Routes come
// last, after the route count says whether they fit under max_routes.
var tables = []table{
	{name: "entPhysicalTable", cols: []string{cEntClass, cEntDescr, cEntName, cEntHwRev, cEntFwRev, cEntSwRev, cEntSerial, cEntMfgName, cEntModelName}},
	{name: "ifTable", cols: []string{cIfDescr, cIfType, cIfMtu, cIfSpeed, cIfPhysAddress, cIfAdminStatus, cIfOperStatus, cIfInUcast, cIfInDiscards, cIfInErrors, cIfOutUcast, cIfOutDiscards, cIfOutErrors}},
	{name: "ifXTable", cols: []string{cIfName, cIfHCInOctets, cIfHCInUcast, cIfHCInMcast, cIfHCInBcast, cIfHCOutOctets, cIfHCOutUcast, cIfHCOutMcast, cIfHCOutBcast, cIfHighSpeed, cIfAlias}},
	{name: "ifStackTable", cols: []string{cIfStackStatus}},
	{name: "dot3StatsTable", cols: []string{cDot3Duplex}},
	{name: "ipAddrTable", cols: []string{cIPAdEntIfIndex, cIPAdEntNetMask}},
	{name: "ipAddressTable", cols: []string{cIPAddressIfIndex, cIPAddressType, cIPAddressPrefix, cIPAddressOrigin}},
	{name: "ipNetToPhysicalTable", cols: []string{cIPNetToPhysPhys, cIPNetToPhysType, cIPNetToPhysState}},
	{name: "ipNetToMediaTable", cols: []string{cIPNetToMediaPhys, cIPNetToMediaType}},
	{name: "dot1dBasePortTable", cols: []string{cBasePortIfIndex}},
	{name: "dot1dStpPortTable", cols: []string{cStpPortState}},
	{name: "dot1qTpFdbTable", cols: []string{cQFdbPort, cQFdbStatus}},
	{name: "dot1dTpFdbTable", cols: []string{cTpFdbPort, cTpFdbStatus}},
	{name: "dot1qVlanCurrentTable", cols: []string{cQVlanFdbID, cQVlanCurrentEgress, cQVlanCurrentUntagged}},
	{name: "dot1qVlanStaticTable", cols: []string{cQVlanStaticName, cQVlanStaticEgress, cQVlanStaticUntagged}},
	{name: "dot1qPortVlanTable", cols: []string{cQPvid}},
	{name: "lldpLocPortTable", cols: []string{cLldpLocPortIDSubtype, cLldpLocPortID, cLldpLocPortDesc}},
	{name: "lldpRemTable", cols: []string{cLldpRemChassisSub, cLldpRemChassisID, cLldpRemPortIDSubtype, cLldpRemPortID, cLldpRemPortDesc, cLldpRemSysName, cLldpRemSysDesc, cLldpRemCapSupported, cLldpRemCapEnabled}},
	{name: "lldpRemManAddrTable", cols: []string{cLldpRemManAddrIf}},
	{name: "cdpCacheTable", cols: []string{cCdpDeviceID, cCdpAddressType, cCdpAddress, cCdpVersion, cCdpDevicePort, cCdpPlatform, cCdpCapabilities}},
	{name: "bgpPeerTable", cols: []string{cBgpPeerState, cBgpPeerIdentifier, cBgpPeerAdminStatus, cBgpPeerLocalAddr, cBgpPeerRemoteAs, cBgpPeerEstTime}},
	{name: "ospfAreaTable", cols: []string{cOspfAreaID, cOspfAreaImport, cOspfAreaLsaCount}},
	{name: "ospfIfTable", cols: []string{cOspfIfAreaID, cOspfIfType, cOspfIfAdminStat, cOspfIfPriority, cOspfIfState, cOspfIfDR, cOspfIfBDR}},
	{name: "ospfIfMetricTable", cols: []string{cOspfIfMetric}},
	{name: "ospfNbrTable", cols: []string{cOspfNbrState, cOspfNbrRtrID, cOspfNbrPriority, cOspfNbrEvents}},
	{name: "dot3adAggPortTable", cols: []string{cLagPortAttachedAggID, cLagPortSelectedAggID, cLagPortActorSystemID, cLagPortActorOperKey, cLagPortPartnerSystemID, cLagPortPartnerOperKey, cLagPortActorOperState}},
	{name: "hrProcessorTable", cols: []string{cHrProcessorLoad}},
	{name: "hrStorageTable", cols: []string{cHrStorageType, cHrStorageDescr, cHrStorageUnits, cHrStorageSize, cHrStorageUsed}},
	{name: "entPhySensorTable", cols: []string{cSensorType, cSensorScale, cSensorPrecision, cSensorValue, cSensorStatus}},
	{name: "mtxrGaugeTable", cols: []string{cMtxrGaugeName, cMtxrGaugeValue, cMtxrGaugeUnit}, vendor: entMikroTik},
	{name: "inetCidrRouteTable", cols: []string{cInetCidrRouteIfIndex, cInetCidrRouteType, cInetCidrRouteProto, cInetCidrRouteMetric1}, routes: true},
	{name: "ipCidrRouteTable", cols: []string{cIPCidrRouteIfIndex, cIPCidrRouteType, cIPCidrRouteProto, cIPCidrRouteMetric1}, routes: true},
}

// Enterprise numbers (SMI Network Management Private Enterprise Codes)
// that sysObjectID starts with, .1.3.6.1.4.1.<n>.
const (
	entCisco    = 9
	entMikroTik = 14988
)

var vendors = map[int]string{
	9: "Cisco", 11: "HPE", 43: "3Com", 171: "D-Link", 207: "Allied Telesis", 311: "Microsoft",
	674: "Dell", 1588: "Brocade", 1916: "Extreme Networks", 1991: "Brocade", 2011: "Huawei",
	2272: "Nortel", 2636: "Juniper", 3076: "Cisco", 4413: "Ubiquiti", 4526: "Netgear",
	5624: "Enterasys", 6027: "Dell", 6486: "Alcatel-Lucent", 6876: "VMware", 8072: "Net-SNMP",
	9303: "Hirschmann", 10002: "Ubiquiti", 11863: "TP-Link", 12356: "Fortinet", 14823: "Aruba",
	14988: "MikroTik", 25461: "Palo Alto Networks", 25506: "H3C", 30065: "Arista",
	41112: "Ubiquiti", 47196: "Aruba",
}
