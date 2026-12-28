#requires -Version 7.4
param(
    [Parameter(Mandatory)][ValidatePattern('^.+@sha256:[a-f0-9]{64}$')][string]$Image,
    [Parameter(Mandatory)][string]$Context,
    [Parameter(Mandatory)][string]$Namespace,
    [Parameter(Mandatory)][string]$Claim,
    [Parameter(Mandatory)][ValidateCount(2,2)][string[]]$Hostnames,
    [Parameter(Mandatory)][ValidatePattern('^daft-[a-z0-9]{1,20}$', Options='None')][string]$Run
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($Hostnames[0] -eq $Hostnames[1]) { throw 'Choose two distinct hostname labels' }
$k = @('--context', $Context, '--namespace', $Namespace)
$pvc = kubectl @k get pvc $Claim -o json | ConvertFrom-Json
if ($pvc.status.phase -ne 'Bound' -or 'ReadWriteMany' -notin $pvc.spec.accessModes) {
    throw 'Select a bound ReadWriteMany claim'
}

function Start-LabJob([string]$Phase, [int]$Rank = 0) {
    $name = "$Run-$Phase"
    $arguments = @($Phase)
    $volumes = @(@{name='tmp'; emptyDir=@{sizeLimit='512Mi'}})
    $mounts = @(@{name='tmp'; mountPath='/tmp'})
    if ($Phase -eq 'worker') {
        $name += "-$Rank"
        $arguments += "$Rank"
        $volumes += @{name='input'; persistentVolumeClaim=@{claimName=$Claim; readOnly=$true}}
        $volumes += @{name='output'; persistentVolumeClaim=@{claimName=$Claim}}
        $mounts += @{name='input'; mountPath='/images'; subPath="$Run/images"; readOnly=$true}
        $mounts += @{name='output'; mountPath='/output'; subPath="$Run/part-$Rank"}
    } else {
        $volumes += @{name='lab'; persistentVolumeClaim=@{claimName=$Claim; readOnly=($Phase -eq 'verify')}}
        $mounts += @{name='lab'; mountPath='/lab'; readOnly=($Phase -eq 'verify')}
    }
    $pod = @{
        nodeSelector=@{'kubernetes.io/hostname'=$Hostnames[$Rank];'kubernetes.io/os'='linux';'kubernetes.io/arch'='amd64'}
        restartPolicy='Never'; automountServiceAccountToken=$false
        securityContext=@{runAsNonRoot=$true; runAsUser=1000; runAsGroup=1000; seccompProfile=@{type='RuntimeDefault'}}
        volumes=$volumes
        containers=@(@{
            name='daft'; image=$Image; args=$arguments; volumeMounts=$mounts
            env=@(@{name='NODE_NAME'; valueFrom=@{fieldRef=@{fieldPath='spec.nodeName'}}},@{name='RUN';value=$Run})
            securityContext=@{allowPrivilegeEscalation=$false; readOnlyRootFilesystem=$true; capabilities=@{drop=@('ALL')}}
            resources=@{requests=@{cpu='500m'; memory='1Gi'}; limits=@{cpu='1'; memory='2Gi'}}
        })
    }
    $job = @{
        apiVersion='batch/v1'; kind='Job'; metadata=@{name=$name; namespace=$Namespace}
        spec=@{backoffLimit=0; activeDeadlineSeconds=300; template=@{spec=$pod}}
    }
    $job | ConvertTo-Json -Depth 16 | kubectl @k create -f -
}

function Wait-LabJob([string]$Name) {
    $deadline = (Get-Date).AddMinutes(6)
    do {
        Start-Sleep -Seconds 4
        $job = kubectl @k get job $Name -o json | ConvertFrom-Json
        if ($job.status.failed -or $job.status.succeeded) {
            kubectl @k logs "job/$Name"
            if ($job.status.failed) { throw "$Name failed" }
            return
        }
    } while ((Get-Date) -lt $deadline)
    throw "$Name timed out"
}

Start-LabJob seed
Wait-LabJob "$Run-seed"
Start-LabJob worker 0
Start-LabJob worker 1
Wait-LabJob "$Run-worker-0"
Wait-LabJob "$Run-worker-1"
Start-LabJob verify
Wait-LabJob "$Run-verify"
