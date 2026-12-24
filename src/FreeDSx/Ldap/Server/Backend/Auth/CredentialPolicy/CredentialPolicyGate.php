<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\CredentialPolicyUnavailableException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncReadiness;
use Throwable;

/**
 * Refuses on a read-only node each account its own credential policy refuses, deciding each one once per request.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class CredentialPolicyGate implements CredentialPolicyGateInterface
{
    /**
     * @var array<string, bool> Whether each account was refused, keyed by its normalized DN in primary names.
     */
    private array $refused = [];

    private ?ResolvedCredentialPolicy $policy = null;

    public function __construct(
        private readonly CredentialPolicyEvaluator $evaluator,
        private readonly NodeCredentialPolicies $policies,
        private readonly NodeId $id,
        private readonly DataSyncReadiness $readiness,
        private readonly ManagerElevation $manager,
        private readonly AttributeTypeSpelling $spelling,
        private readonly EventLogger $events,
    ) {}

    public function refuses(Dn $account): bool
    {
        // The manager binds under this server's own system policy, never the topology's.
        if ($this->manager->isManager($account)) {
            return false;
        }

        $key = $this->spelling->dn($account)->normalizedString();

        return $this->refused[$key] ??= $this->decide($account);
    }

    public function clear(): void
    {
        $this->refused = [];
        $this->policy = null;
    }

    private function decide(Dn $account): bool
    {
        $decision = $this->decision($account);

        if ($decision->reason === CredentialPolicyReason::Allowed) {
            return false;
        }
        // A configuration entry is refused by its own checks too, and any client could otherwise fill the log with it.
        if ($decision->reason !== CredentialPolicyReason::ReservedContext) {
            $this->record(
                $account,
                $decision,
            );
        }

        return true;
    }

    private function decision(Dn $account): CredentialPolicyDecision
    {
        try {
            $this->policy ??= $this->evaluator->resolve(
                $this->policies->read($this->id),
                $this->readiness->scope()->base,
            );
        } catch (CredentialPolicyUnavailableException $e) {
            return CredentialPolicyDecision::refuse($e->reason);
        } catch (Throwable) {
            // Any answer to a failure but a refusal would reveal that the name exists.
            return CredentialPolicyDecision::refuse(CredentialPolicyReason::Undecided);
        }

        return $this->evaluator->decide(
            $account,
            $this->policy,
        );
    }

    private function record(
        Dn $account,
        CredentialPolicyDecision $decision,
    ): void {
        $context = [
            EventContext::DN => $account->toString(),
            EventContext::REASON => $decision->reason->value,
        ];

        if ($decision->attribute !== '') {
            $context[EventContext::ATTRIBUTE] = $decision->attribute;
        }

        $this->events->record(
            ServerEvent::CredentialPolicyRefused,
            $context,
        );
    }
}
