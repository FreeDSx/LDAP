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

namespace FreeDSx\Ldap\Server\Operation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\AccessControl\OperationTargetDn;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolations;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\LimitRuleEntry;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * The outcome of a dispatched write, carrying any schema violations collected during it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class WriteOperationResult implements AuditableResult
{
    private function __construct(
        private LdapMessageRequest $message,
        private SchemaViolations $schemaViolations,
    ) {}

    public static function success(
        LdapMessageRequest $message,
        SchemaViolations $schemaViolations,
    ): self {
        return new self(
            $message,
            $schemaViolations,
        );
    }

    public function outcome(): OperationOutcome
    {
        return OperationOutcome::Succeeded;
    }

    public function resultCode(): int
    {
        return ResultCode::SUCCESS;
    }

    public function record(
        OperationAuditor $auditor,
        TokenInterface $token,
    ): void {
        $auditor->recordSchemaViolations(
            $this->schemaViolations,
            $this->message,
            $token,
        );

        $auditor->recordWriteSuccess(
            $this->message,
            $token,
        );

        $this->recordPasswordChange(
            $auditor,
            $token,
        );
        $this->recordRuleChange(
            $auditor,
            $token,
        );
    }

    private function recordPasswordChange(
        OperationAuditor $auditor,
        TokenInterface $token,
    ): void {
        $request = $this->message->getRequest();

        if (!$request instanceof ModifyRequest || !self::changesPassword($request)) {
            return;
        }

        $auditor->recordPasswordModifySuccess(
            $this->message,
            $request->getDn(),
            $token,
        );
    }

    private static function changesPassword(ModifyRequest $request): bool
    {
        $password = new Attribute(AttributeTypeOid::NAME_USER_PASSWORD);

        foreach ($request->getChanges() as $change) {
            if ($change->getAttribute()->equals($password)) {
                return true;
            }
        }

        return false;
    }

    private function recordRuleChange(
        OperationAuditor $auditor,
        TokenInterface $token,
    ): void {
        $target = OperationTargetDn::of($this->message->getRequest());
        if ($target === null) {
            return;
        }

        $event = self::ruleChangeAt($target);
        if ($event === null) {
            return;
        }

        $auditor->recordRuleChange(
            $event,
            Rdn::unescape($target->getRdn()->getValue()),
            $this->message,
            $token,
        );
    }

    private static function ruleChangeAt(Dn $target): ?ServerEvent
    {
        return match (true) {
            AccessRuleEntry::isRule($target) => ServerEvent::AccessRuleChanged,
            LimitRuleEntry::isRule($target) => ServerEvent::LimitRuleChanged,
            default => null,
        };
    }
}
