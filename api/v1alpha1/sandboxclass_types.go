package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// SandboxClass is what a Sandbox is made from (D112, docs/decisions/Q188-sandbox-api-ruling.md):
// a cluster-scoped, admin-only, fully typed description of one kind of
// microVM. It fixes the RuntimeClass, the image the Sandbox may run, its
// size, its security level, the labels policies select it on and where it
// may be placed. The TCP ports are the Sandbox's own (Q216). It holds no pod template
// and no driver configuration: boxe-controller renders the pod from these
// fields (internal/sandboxrender), and the rules that protect the node
// (P5.10) stay fixed whatever a class says.
//
// A namespace may make Sandboxes of a class only where RBAC grants the verb
// use on sandboxclasses, resource name the class, in that namespace (D113,
// the admission policy boxe-sandbox-class-use).
//
// Every field is shaped so that its absence allows less (ADR 0008): see
// sandboxClassFields in sandboxclass_crd_test.go for each one's absent
// meaning.
//
// The name becomes the value of the pod label boxe.dev/class, so it is a
// DNS label of at most 63 characters.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=boxclass,categories=boxe
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 63 && self.metadata.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')",message="a SandboxClass name is a label value: a DNS label (lower-case letters, digits and '-') of at most 63 characters"
// +kubebuilder:printcolumn:name="Runtime",type=string,JSONPath=`.spec.runtimeClassName`
// +kubebuilder:printcolumn:name="Level",type=string,JSONPath=`.spec.security.level`
// +kubebuilder:printcolumn:name="Image",type=string,JSONPath=`.spec.image.default`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type SandboxClass struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec SandboxClassSpec `json:"spec"`
	// +optional
	Status SandboxClassStatus `json:"status,omitempty"`
}

// SandboxClassSpec is the class's typed fields (D114, D123).
type SandboxClassSpec struct {
	// RuntimeClassName is the RuntimeClass every Sandbox of the class runs
	// under. It must be one of the install's sandboxRuntimeClasses
	// (boxe-system/boxe-install), else the class is not Accepted.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	RuntimeClassName string `json:"runtimeClassName"`
	// +required
	Image ClassImage `json:"image"`
	// +required
	Resources ClassResources `json:"resources"`
	// Labels are added to every pod of the class, for policies to select
	// on beside boxe.dev/class (which boxe sets). Each key starts with
	// boxe.dev/; boxe.dev/sandbox and boxe.dev/class are refused.
	// +optional
	// +kubebuilder:validation:MaxProperties=8
	// +kubebuilder:validation:XValidation:rule="self.all(k, k.startsWith('boxe.dev/') && k != 'boxe.dev/sandbox' && k != 'boxe.dev/class')",message="a class label key must start with boxe.dev/, and may not be boxe.dev/sandbox or boxe.dev/class (boxe sets those)"
	Labels map[string]LabelValue `json:"labels,omitempty"`
	// Env is set in container main of every Sandbox of the class, after
	// boxe's own trust variables. Literal values: no $(VAR) expansion. A
	// Sandbox cannot override a name set here (D115).
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +listType=map
	// +listMapKey=name
	Env []EnvVar `json:"env,omitempty"`
	// Disk is one ephemeral volume (emptyDir) mounted in container main.
	// +optional
	Disk *ClassDisk `json:"disk,omitempty"`
	// Security is the level the Guest's agent code runs at (D123). Absent
	// means level NonRoot.
	// +optional
	Security *ClassSecurity `json:"security,omitempty"`
	// ReadyCommand is container main's exec readiness probe.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	// +listType=atomic
	ReadyCommand []CommandArg1K `json:"readyCommand,omitempty"`
	// +optional
	Placement *ClassPlacement `json:"placement,omitempty"`
}

// LabelValue is a Kubernetes label value.
// +kubebuilder:validation:MaxLength=63
// +kubebuilder:validation:Pattern=`^(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?$`
type LabelValue string

// CommandArg1K is one item of a readiness command.
// +kubebuilder:validation:MaxLength=1024
type CommandArg1K string

// CommandArg is one item of a command or its arguments.
// +kubebuilder:validation:MaxLength=4096
type CommandArg string

// ClassImage is the image a Sandbox of the class runs.
//
// +kubebuilder:validation:XValidation:rule="!has(self.allowed) || !self.allowed.exists(e, e == '*') || size(self.allowed) == 1",message="'*' (any image) must be the only entry of image.allowed"
type ClassImage struct {
	// Default is the image a Sandbox runs when it names none. It is
	// always allowed.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:Pattern=`^[^\s]+$`
	Default string `json:"default"`
	// Allowed are the other images a Sandbox may name. Absent: only the
	// default. Exactly ["*"]: any image. Otherwise each entry is an exact
	// repository (no tag or digest: any tag or digest of it), or a prefix
	// that ends in "/". Compared as literal strings, with no normalisation:
	// "python" does not allow "docker.io/library/python".
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +listType=set
	Allowed []ImagePattern `json:"allowed,omitempty"`
}

// ImagePattern is one image.allowed entry: "*", a repository with no tag
// or digest, or a prefix ending in "/".
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=512
// +kubebuilder:validation:Pattern=`^(\*|[A-Za-z0-9][-A-Za-z0-9.]*(:[0-9]+)?(/[a-z0-9]+([._-]+[a-z0-9]+)*)*/?)$`
type ImagePattern string

// ClassResources are the class's default size and the most a Sandbox may
// ask for.
//
// +kubebuilder:validation:XValidation:rule="!has(self.max) || !has(self.max.cpu) || quantity(self.max.cpu).compareTo(quantity(self.default.cpu)) >= 0",message="resources.max.cpu must be at least resources.default.cpu"
// +kubebuilder:validation:XValidation:rule="!has(self.max) || !has(self.max.memory) || quantity(self.max.memory).compareTo(quantity(self.default.memory)) >= 0",message="resources.max.memory must be at least resources.default.memory"
type ClassResources struct {
	// Default is every Sandbox's size unless it asks for another. Requests
	// equal limits; Kata sizes the VM from them.
	// +required
	Default Resources `json:"default"`
	// Max bounds what a Sandbox may ask for. A value left out is the
	// default: a Sandbox may then only ask for the default or less.
	// +optional
	Max *ResourcesMax `json:"max,omitempty"`
}

// Resources are a CPU and a memory quantity, both set and above zero.
//
// +kubebuilder:validation:XValidation:rule="quantity(self.cpu).isGreaterThan(quantity('0'))",message="cpu must be above zero"
// +kubebuilder:validation:XValidation:rule="quantity(self.memory).isGreaterThan(quantity('0'))",message="memory must be above zero"
type Resources struct {
	// +required
	CPU Quantity `json:"cpu"`
	// +required
	Memory Quantity `json:"memory"`
}

// ResourcesMax are an optional CPU and an optional memory quantity, each
// above zero when set.
//
// +kubebuilder:validation:XValidation:rule="!has(self.cpu) || quantity(self.cpu).isGreaterThan(quantity('0'))",message="cpu must be above zero"
// +kubebuilder:validation:XValidation:rule="!has(self.memory) || quantity(self.memory).isGreaterThan(quantity('0'))",message="memory must be above zero"
type ResourcesMax struct {
	// +optional
	CPU *Quantity `json:"cpu,omitempty"`
	// +optional
	Memory *Quantity `json:"memory,omitempty"`
}

// Quantity is a resource quantity written as a string ("500m", "2Gi").
// DECISION(P8.4): a string, not resource.Quantity, so the schema is a plain
// typed string (no int-or-string) and CEL's quantity() reads it directly.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=32
// +kubebuilder:validation:XValidation:rule="isQuantity(self)",message="not a resource quantity"
type Quantity string

// Parse returns q as a resource.Quantity.
func (q Quantity) Parse() (resource.Quantity, error) { return resource.ParseQuantity(string(q)) }

// ClassDisk is one ephemeral volume.
type ClassDisk struct {
	// MountPath is where container main sees the volume: an absolute path,
	// not / and not under /etc/boxe, /proc, /sys or /dev.
	// +required
	// +kubebuilder:validation:MinLength=2
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^(/[A-Za-z0-9._-]+)+$`
	// +kubebuilder:validation:XValidation:rule="!self.split('/').exists(s, s == '.' || s == '..') && !['/etc/boxe', '/proc', '/sys', '/dev'].exists(p, self == p || self.startsWith(p + '/'))",message="disk.mountPath may not be under /etc/boxe, /proc, /sys or /dev, or hold . or .. segments"
	MountPath string `json:"mountPath"`
	// Size is the emptyDir's sizeLimit.
	// +required
	// +kubebuilder:validation:XValidation:rule="quantity(self).isGreaterThan(quantity('0'))",message="disk.size must be above zero"
	Size Quantity `json:"size"`
}

// SecurityLevel is what agent code may do to its own Guest (D123). The
// order is total: NonRoot < Root < Root with capabilities < Privileged.
// +kubebuilder:validation:Enum=NonRoot;Root;Privileged
type SecurityLevel string

// The security levels.
const (
	// SecurityNonRoot: the class's runAsUser and runAsGroup (1000 when
	// absent), no capabilities, no privilege escalation, seccomp
	// RuntimeDefault.
	SecurityNonRoot SecurityLevel = "NonRoot"
	// SecurityRoot: UID 0 with the runtime's default capabilities plus
	// addCapabilities, seccomp RuntimeDefault; not privileged.
	SecurityRoot SecurityLevel = "Root"
	// SecurityPrivileged: privileged: true, UID 0. Inside the VM only,
	// while the Kata runtime sets privileged_without_host_devices.
	SecurityPrivileged SecurityLevel = "Privileged"
)

// ClassSecurity is the class's security level.
//
// +kubebuilder:validation:XValidation:rule="!has(self.addCapabilities) || size(self.addCapabilities) == 0 || (has(self.level) && self.level == 'Root')",message="security.addCapabilities is allowed only at level Root"
// +kubebuilder:validation:XValidation:rule="(!has(self.runAsUser) && !has(self.runAsGroup)) || !has(self.level) || self.level == 'NonRoot'",message="security.runAsUser and security.runAsGroup are allowed only at level NonRoot"
type ClassSecurity struct {
	// Level is NonRoot when absent.
	// +optional
	Level SecurityLevel `json:"level,omitempty"`
	// AddCapabilities are added to the runtime's default set, at level
	// Root only. There is no drop list: a class that wants fewer
	// capabilities uses NonRoot.
	// +optional
	// +kubebuilder:validation:MaxItems=41
	// +listType=set
	AddCapabilities []Capability `json:"addCapabilities,omitempty"`
	// RunAsUser is the UID container main runs as at level NonRoot, and
	// the pod's runAsUser (Q215). 1000 when absent; 0 (root) is refused.
	// No capability comes with it: SETUID and SETGID stay dropped.
	// +optional
	// +kubebuilder:validation:XValidation:rule="self >= 1 && self <= 2147483647",message="security.runAsUser must be 1 to 2147483647 (0 is root)"
	RunAsUser *int64 `json:"runAsUser,omitempty"`
	// RunAsGroup is the GID container main runs as at level NonRoot, and
	// the pod's runAsGroup and fsGroup (Q215). 1000 when absent; 0 is
	// refused.
	// +optional
	// +kubebuilder:validation:XValidation:rule="self >= 1 && self <= 2147483647",message="security.runAsGroup must be 1 to 2147483647 (0 is root's group)"
	RunAsGroup *int64 `json:"runAsGroup,omitempty"`
}

// Capability is a Linux capability name without CAP_. ALL is not one.
// +kubebuilder:validation:Enum=CHOWN;DAC_OVERRIDE;DAC_READ_SEARCH;FOWNER;FSETID;KILL;SETGID;SETUID;SETPCAP;LINUX_IMMUTABLE;NET_BIND_SERVICE;NET_BROADCAST;NET_ADMIN;NET_RAW;IPC_LOCK;IPC_OWNER;SYS_MODULE;SYS_RAWIO;SYS_CHROOT;SYS_PTRACE;SYS_PACCT;SYS_ADMIN;SYS_BOOT;SYS_NICE;SYS_RESOURCE;SYS_TIME;SYS_TTY_CONFIG;MKNOD;LEASE;AUDIT_WRITE;AUDIT_CONTROL;SETFCAP;MAC_OVERRIDE;MAC_ADMIN;SYSLOG;WAKE_ALARM;BLOCK_SUSPEND;AUDIT_READ;PERFMON;BPF;CHECKPOINT_RESTORE
type Capability string

// Capabilities is every Capability the schema allows, in the kernel's order.
var Capabilities = []Capability{"CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID",
	"SETPCAP", "LINUX_IMMUTABLE", "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER",
	"SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE",
	"SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN",
	"SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF", "CHECKPOINT_RESTORE"}

// ClassPlacement narrows where the class's Sandboxes run. boxe always adds
// its own node selector (boxe.dev/sandbox-node: "true") and toleration,
// which a class cannot remove or override.
type ClassPlacement struct {
	// NodeSelector is ANDed with boxe's own.
	// +optional
	// +kubebuilder:validation:MaxProperties=8
	// +kubebuilder:validation:XValidation:rule="!('boxe.dev/sandbox-node' in self)",message="placement.nodeSelector may not set boxe.dev/sandbox-node (boxe sets it)"
	NodeSelector map[string]LabelValue `json:"nodeSelector,omitempty"`
	// Tolerations are added to boxe's own. Each names a key; none may
	// tolerate boxe.dev/not-enforcing, the taint that keeps Sandboxes off
	// a node whose boxe-node is not enforcing yet.
	// +optional
	// +kubebuilder:validation:MaxItems=8
	// +listType=atomic
	// +kubebuilder:validation:XValidation:rule="self.all(t, has(t.key) && t.key != '' && t.key != 'boxe.dev/not-enforcing')",message="every placement.tolerations entry names a key (no wildcard), and none may be boxe.dev/not-enforcing"
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
}

// EnvVar is a literal environment variable: no $(VAR) expansion and no
// valueFrom.
type EnvVar struct {
	// Name is 1-256 printable ASCII characters, with no space and no "=".
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^[!-<>-~]+$`
	Name string `json:"name"`
	// +optional
	// +kubebuilder:validation:MaxLength=8192
	Value string `json:"value,omitempty"`
}

// A SandboxClass's condition is ConditionAccepted: True (ReasonAccepted)
// when boxe-controller would make Sandboxes of the class, every field valid
// and its RuntimeClass one of the install's; False with ReasonInvalid
// otherwise.

// SandboxClassStatus is what boxe-controller last decided about the class.
type SandboxClassStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true

// SandboxClassList is a list of SandboxClasses.
type SandboxClassList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SandboxClass `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(GroupVersion, &SandboxClass{}, &SandboxClassList{})
		return nil
	})
}
