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

namespace FreeDSx\Ldap\Server\Backend\Write;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;

/**
 * Clears an account's recorded failures along with its lock, so an administrative unlock does not lock again at once.
 *
 * @internal
 */
final readonly class AccountUnlockWriteHandler implements WriteHandlerInterface
{
    public function __construct(
        private WriteHandlerInterface $writes,
        private Schema $schema,
    ) {}

    public function handle(
        WriteRequestInterface $request,
        WriteContext $context,
    ): void {
        if ($context->isSystem() || !$request instanceof UpdateCommand || !$this->removesLock($request)) {
            $this->writes->handle(
                $request,
                $context,
            );

            return;
        }

        $this->writes->handle(
            new UpdateCommand(
                $request->dn,
                $request->changes,
                [
                    ...$request->systemChanges,
                    Change::replace(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
                ],
            ),
            $context,
        );
    }

    private function removesLock(UpdateCommand $request): bool
    {
        foreach ($request->changes as $change) {
            if ($this->removesValues($change) && $this->namesLock($change)) {
                return true;
            }
        }

        return false;
    }

    private function removesValues(Change $change): bool
    {
        return $change->getType() === Change::TYPE_DELETE
            || ($change->getType() === Change::TYPE_REPLACE && $change->getAttribute()->count() === 0);
    }

    private function namesLock(Change $change): bool
    {
        $attributeType = $this->schema->getAttributeType($change->getAttribute()->getName());

        return $attributeType?->primaryName() === PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME;
    }
}
