;; Smart Grid Integrity Monitor Smart Contract
;; 
;; A decentralized platform for real-time energy consumption monitoring and fraud prevention.
;; This contract enables utility companies to register smart meters, track consumption patterns,
;; automatically detect anomalies through deviation analysis, and enforce financial penalties
;; for suspicious activity. All actions are recorded on-chain for complete transparency and
;; regulatory compliance, providing an immutable audit trail for investigations.

;; The contract owner has administrative privileges for system configuration
(define-constant contract-administrator tx-sender)

;; Error codes returned when operations fail due to authorization or validation issues
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-RESOURCE-NOT-FOUND (err u101))
(define-constant ERR-DUPLICATE-ENTRY (err u102))
(define-constant ERR-INVALID-PARAMETERS (err u103))
(define-constant ERR-INSUFFICIENT-FUNDS (err u104))
(define-constant ERR-OPERATION-FORBIDDEN (err u105))
(define-constant ERR-DEVICE-DISABLED (err u106))
(define-constant ERR-CASE-ALREADY-RESOLVED (err u107))
(define-constant ERR-INVALID-WALLET-ADDRESS (err u108))
(define-constant ERR-OWNERSHIP-VERIFICATION-FAILED (err u109))

;; Deviation thresholds define risk levels - percentage above baseline triggers investigation
(define-constant low-risk-threshold u150)
(define-constant medium-risk-threshold u200)
(define-constant high-risk-threshold u300)

;; Financial penalties assessed based on fraud severity level
(define-constant minor-violation-penalty u1000000)
(define-constant moderate-violation-penalty u5000000)
(define-constant severe-violation-penalty u10000000)

;; Input validation boundaries to ensure data integrity
(define-constant max-physical-address-length u100)
(define-constant min-energy-consumption u1)
(define-constant max-device-identifier u999999)
(define-constant max-investigation-identifier u999999)

;; System-wide state tracking for operational metrics
(define-data-var registered-devices-total uint u0)
(define-data-var penalties-collected-total uint u0)
(define-data-var contract-treasury-balance uint u0)
(define-data-var device-id-counter uint u1)
(define-data-var investigation-id-counter uint u1)

;; Primary registry storing all smart meter configurations and current states
(define-map smart-device-registry
  { device-identifier: uint }
  {
    property-owner: principal,
    installation-location: (string-ascii 100),
    expected-consumption-kwh: uint,
    latest-consumption-kwh: uint,
    last-reading-block: uint,
    total-readings-count: uint,
    is-currently-active: bool,
    detected-anomalies-count: uint
  }
)

;; Time-series storage of all consumption readings for forensic analysis
(define-map energy-consumption-records
  { device-identifier: uint, reading-sequence-number: uint }
  {
    measured-consumption-kwh: uint,
    measurement-block-height: uint,
    reading-timestamp: uint,
    baseline-deviation-percentage: uint
  }
)

;; Active fraud investigations with associated penalties and resolution status
(define-map fraud-investigation-registry
  { investigation-identifier: uint }
  {
    implicated-device-id: uint,
    case-opened-block: uint,
    violation-severity-classification: (string-ascii 10),
    assessed-penalty-amount: uint,
    is-case-resolved: bool,
    resolution-block-height: (optional uint)
  }
)

;; Access control list for authorized utility company operators
(define-map utility-operator-permissions
  { operator-wallet: principal }
  { has-system-access: bool }
)

;; Tracks the number of devices owned by each property owner
(define-map property-owner-device-registry
  { owner-wallet: principal }
  { owned-devices-count: uint }
)

;; Validates that a principal address is not the zero/burn address
(define-private (is-valid-principal (wallet-address principal))
  (not (is-eq wallet-address 'SP000000000000000000002Q6VF78))
)

;; Ensures device identifier is within acceptable system bounds
(define-private (is-valid-device-id (device-id uint))
  (and 
    (> device-id u0)
    (<= device-id max-device-identifier)
  )
)

;; Ensures investigation identifier is within acceptable system bounds
(define-private (is-valid-investigation-id (investigation-id uint))
  (and 
    (> investigation-id u0)
    (<= investigation-id max-investigation-identifier)
  )
)

;; Validates energy consumption readings are positive and reasonable
(define-private (is-valid-consumption-value (kilowatt-hours uint))
  (and 
    (>= kilowatt-hours min-energy-consumption)
    (<= kilowatt-hours u999999999)
  )
)

;; Checks physical address string meets length requirements
(define-private (is-valid-location-address (physical-location (string-ascii 100)))
  (and 
    (> (len physical-location) u0)
    (<= (len physical-location) max-physical-address-length)
  )
)

;; Determines if the transaction sender is the contract administrator
(define-private (caller-is-administrator)
  (is-eq tx-sender contract-administrator)
)

;; Checks if a principal has been granted utility operator privileges
(define-private (principal-is-authorized-operator (operator-wallet principal))
  (default-to false 
    (get has-system-access 
      (map-get? utility-operator-permissions { operator-wallet: operator-wallet })
    )
  )
)

;; Verifies that a specific wallet owns a particular device
(define-private (wallet-owns-device (device-id uint) (wallet-address principal))
  (match (map-get? smart-device-registry { device-identifier: device-id })
    device-record (is-eq (get property-owner device-record) wallet-address)
    false
  )
)

;; Checks whether a device has been registered in the system
(define-private (device-is-registered (device-id uint))
  (is-some (map-get? smart-device-registry { device-identifier: device-id }))
)

;; Checks whether an investigation case exists in the database
(define-private (investigation-is-registered (investigation-id uint))
  (is-some (map-get? fraud-investigation-registry { investigation-identifier: investigation-id }))
)

;; Calculates how far current consumption deviates from established baseline
(define-private (calculate-consumption-deviation (baseline-value uint) (current-value uint))
  (if (is-eq baseline-value u0)
    u100
    (/ (* current-value u100) baseline-value)
  )
)

;; Assigns a risk classification based on deviation from normal consumption
(define-private (determine-risk-classification (deviation-percentage uint))
  (if (>= deviation-percentage high-risk-threshold)
    "high"
    (if (>= deviation-percentage medium-risk-threshold)
      "medium"
      (if (>= deviation-percentage low-risk-threshold)
        "low"
        "normal"
      )
    )
  )
)

;; Determines the appropriate financial penalty for a given violation severity
(define-private (determine-penalty-amount (severity-classification (string-ascii 10)))
  (if (is-eq severity-classification "high")
    severe-violation-penalty
    (if (is-eq severity-classification "medium")
      moderate-violation-penalty
      (if (is-eq severity-classification "low")
        minor-violation-penalty
        u0
      )
    )
  )
)

;; Grants an operator access to submit readings and manage devices
(define-public (grant-operator-authorization (operator-wallet principal))
  (begin
    (asserts! (caller-is-administrator) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-principal operator-wallet) ERR-INVALID-WALLET-ADDRESS)
    (asserts! (not (is-eq operator-wallet contract-administrator)) ERR-INVALID-PARAMETERS)
    
    (map-set utility-operator-permissions 
      { operator-wallet: operator-wallet } 
      { has-system-access: true }
    )
    (ok true)
  )
)

;; Revokes operator access and removes their system privileges
(define-public (revoke-operator-authorization (operator-wallet principal))
  (begin
    (asserts! (caller-is-administrator) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-principal operator-wallet) ERR-INVALID-WALLET-ADDRESS)
    
    (map-set utility-operator-permissions 
      { operator-wallet: operator-wallet } 
      { has-system-access: false }
    )
    (ok true)
  )
)

;; Registers a new smart meter device in the grid monitoring system
(define-public (register-new-device (owner-wallet principal) (installation-address (string-ascii 100)))
  (let (
    (assigned-device-id (var-get device-id-counter))
    (current-portfolio (default-to { owned-devices-count: u0 } 
      (map-get? property-owner-device-registry { owner-wallet: owner-wallet })
    ))
  )
    (asserts! (caller-is-administrator) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-principal owner-wallet) ERR-INVALID-WALLET-ADDRESS)
    (asserts! (is-valid-location-address installation-address) ERR-INVALID-PARAMETERS)
    
    (map-set smart-device-registry
      { device-identifier: assigned-device-id }
      {
        property-owner: owner-wallet,
        installation-location: installation-address,
        expected-consumption-kwh: u0,
        latest-consumption-kwh: u0,
        last-reading-block: block-height,
        total-readings-count: u0,
        is-currently-active: true,
        detected-anomalies-count: u0
      }
    )
    
    (map-set property-owner-device-registry
      { owner-wallet: owner-wallet }
      { owned-devices-count: (+ (get owned-devices-count current-portfolio) u1) }
    )
    
    (var-set device-id-counter (+ assigned-device-id u1))
    (var-set registered-devices-total (+ (var-get registered-devices-total) u1))
    
    (ok assigned-device-id)
  )
)

;; Disables a device to prevent further consumption readings
(define-public (disable-monitoring-device (device-id uint))
  (let (
    (device-record (unwrap! (map-get? smart-device-registry { device-identifier: device-id }) ERR-RESOURCE-NOT-FOUND))
  )
    (asserts! (is-valid-device-id device-id) ERR-INVALID-PARAMETERS)
    (asserts! (or (caller-is-administrator) (wallet-owns-device device-id tx-sender)) ERR-UNAUTHORIZED-ACCESS)
    
    (map-set smart-device-registry
      { device-identifier: device-id }
      (merge device-record { is-currently-active: false })
    )
    
    (ok true)
  )
)

;; Re-enables a previously disabled device for monitoring
(define-public (enable-monitoring-device (device-id uint))
  (let (
    (device-record (unwrap! (map-get? smart-device-registry { device-identifier: device-id }) ERR-RESOURCE-NOT-FOUND))
  )
    (asserts! (caller-is-administrator) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-device-id device-id) ERR-INVALID-PARAMETERS)
    
    (map-set smart-device-registry
      { device-identifier: device-id }
      (merge device-record { is-currently-active: true })
    )
    
    (ok true)
  )
)

;; Records a new energy consumption reading and automatically detects anomalies
(define-public (record-consumption-reading (device-id uint) (measured-kwh uint))
  (let (
    (device-record (unwrap! (map-get? smart-device-registry { device-identifier: device-id }) ERR-RESOURCE-NOT-FOUND))
    (baseline-consumption (get expected-consumption-kwh device-record))
    (deviation-percentage (calculate-consumption-deviation baseline-consumption measured-kwh))
    (risk-classification (determine-risk-classification deviation-percentage))
    (updated-reading-count (+ (get total-readings-count device-record) u1))
  )
    (asserts! (or (caller-is-administrator) (principal-is-authorized-operator tx-sender)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-device-id device-id) ERR-INVALID-PARAMETERS)
    (asserts! (is-valid-consumption-value measured-kwh) ERR-INVALID-PARAMETERS)
    (asserts! (get is-currently-active device-record) ERR-DEVICE-DISABLED)
    
    (map-set energy-consumption-records
      { device-identifier: device-id, reading-sequence-number: updated-reading-count }
      {
        measured-consumption-kwh: measured-kwh,
        measurement-block-height: block-height,
        reading-timestamp: block-height,
        baseline-deviation-percentage: deviation-percentage
      }
    )
    
    (map-set smart-device-registry
      { device-identifier: device-id }
      (merge device-record {
        latest-consumption-kwh: measured-kwh,
        last-reading-block: block-height,
        total-readings-count: updated-reading-count,
        expected-consumption-kwh: (if (is-eq baseline-consumption u0) measured-kwh baseline-consumption),
        detected-anomalies-count: (if (not (is-eq risk-classification "normal"))
                        (+ (get detected-anomalies-count device-record) u1)
                        (get detected-anomalies-count device-record))
      })
    )
    
    (if (not (is-eq risk-classification "normal"))
      (let (
        (assigned-investigation-id (var-get investigation-id-counter))
        (calculated-penalty (determine-penalty-amount risk-classification))
      )
        (map-set fraud-investigation-registry
          { investigation-identifier: assigned-investigation-id }
          {
            implicated-device-id: device-id,
            case-opened-block: block-height,
            violation-severity-classification: risk-classification,
            assessed-penalty-amount: calculated-penalty,
            is-case-resolved: false,
            resolution-block-height: none
          }
        )
        (var-set investigation-id-counter (+ assigned-investigation-id u1))
        (var-set penalties-collected-total (+ (var-get penalties-collected-total) calculated-penalty))
        (ok { 
          reading-accepted: true, 
          anomaly-detected: true, 
          investigation-id: assigned-investigation-id, 
          risk-level: risk-classification 
        })
      )
      (ok { 
        reading-accepted: true, 
        anomaly-detected: false, 
        investigation-id: u0, 
        risk-level: "normal" 
      })
    )
  )
)

;; Resolves an open investigation by collecting the penalty payment
(define-public (resolve-fraud-investigation (investigation-id uint))
  (let (
    (investigation-record (unwrap! (map-get? fraud-investigation-registry { investigation-identifier: investigation-id }) ERR-RESOURCE-NOT-FOUND))
    (penalty-amount (get assessed-penalty-amount investigation-record))
  )
    (asserts! (is-valid-investigation-id investigation-id) ERR-INVALID-PARAMETERS)
    (asserts! (not (get is-case-resolved investigation-record)) ERR-CASE-ALREADY-RESOLVED)
    
    (try! (stx-transfer? penalty-amount tx-sender (as-contract tx-sender)))
    
    (map-set fraud-investigation-registry
      { investigation-identifier: investigation-id }
      (merge investigation-record {
        is-case-resolved: true,
        resolution-block-height: (some block-height)
      })
    )
    
    (var-set contract-treasury-balance (+ (var-get contract-treasury-balance) penalty-amount))
    
    (ok true)
  )
)

;; Allows administrator to withdraw accumulated penalties from contract treasury
(define-public (withdraw-treasury-funds (withdrawal-amount uint))
  (begin
    (asserts! (caller-is-administrator) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (> withdrawal-amount u0) ERR-INVALID-PARAMETERS)
    (asserts! (<= withdrawal-amount (var-get contract-treasury-balance)) ERR-INSUFFICIENT-FUNDS)
    
    (try! (as-contract (stx-transfer? withdrawal-amount tx-sender contract-administrator)))
    (var-set contract-treasury-balance (- (var-get contract-treasury-balance) withdrawal-amount))
    
    (ok true)
  )
)

;; Retrieves complete information about a registered smart meter device
(define-read-only (query-device-information (device-id uint))
  (if (is-valid-device-id device-id)
    (map-get? smart-device-registry { device-identifier: device-id })
    none
  )
)

;; Retrieves a specific historical consumption reading for forensic review
(define-read-only (query-consumption-record (device-id uint) (reading-number uint))
  (if (and (is-valid-device-id device-id) (> reading-number u0))
    (map-get? energy-consumption-records { device-identifier: device-id, reading-sequence-number: reading-number })
    none
  )
)

;; Retrieves details about a specific fraud investigation case
(define-read-only (query-investigation-details (investigation-id uint))
  (if (is-valid-investigation-id investigation-id)
    (map-get? fraud-investigation-registry { investigation-identifier: investigation-id })
    none
  )
)

;; Returns aggregate system statistics for monitoring and reporting
(define-read-only (query-system-statistics)
  {
    total-active-devices: (var-get registered-devices-total),
    accumulated-penalties: (var-get penalties-collected-total),
    current-treasury-balance: (var-get contract-treasury-balance),
    next-device-id: (var-get device-id-counter),
    next-investigation-id: (var-get investigation-id-counter)
  }
)

;; Checks whether a principal has operator authorization
(define-read-only (verify-operator-authorization (operator-wallet principal))
  (if (is-valid-principal operator-wallet)
    (principal-is-authorized-operator operator-wallet)
    false
  )
)

;; Returns the total number of devices owned by a specific principal
(define-read-only (query-owner-device-count (owner-wallet principal))
  (if (is-valid-principal owner-wallet)
    (default-to u0 (get owned-devices-count (map-get? property-owner-device-registry { owner-wallet: owner-wallet })))
    u0
  )
)

;; Calculates the current anomaly score for a device based on latest reading
(define-read-only (calculate-device-anomaly-score (device-id uint))
  (if (is-valid-device-id device-id)
    (match (map-get? smart-device-registry { device-identifier: device-id })
      device-info (calculate-consumption-deviation 
                   (get expected-consumption-kwh device-info) 
                   (get latest-consumption-kwh device-info))
      u0
    )
    u0
  )
)

;; Verifies that a claimed owner actually owns the specified device
(define-read-only (confirm-device-ownership (device-id uint) (claimed-owner principal))
  (if (and (is-valid-device-id device-id) (is-valid-principal claimed-owner))
    (wallet-owns-device device-id claimed-owner)
    false
  )
)