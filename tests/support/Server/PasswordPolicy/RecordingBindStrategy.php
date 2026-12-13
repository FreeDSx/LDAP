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

namespace Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy;

use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\PasswordPolicyBindStrategyInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Stands in for a bind strategy's storage, deciding on the attempt's own state and keeping what each decision changed.
 */
final class RecordingBindStrategy implements PasswordPolicyBindStrategyInterface
{
    public OperationalChanges $recordedChanges;

    /**
     * The lockout or unlock the storage reports having stored with the next decision.
     */
    public ?AccountStateChange $storedChange = null;

    public function __construct(private readonly AccountStateEvaluator $accountStates)
    {
        $this->recordedChanges = OperationalChanges::none();
    }

    public function accountState(PasswordBindAttempt $attempt): AccountState
    {
        return $this->accountStates->stateOf(
            $attempt->state,
            $attempt->policy,
        );
    }

    /**
     * @param callable(UserPasswordState): RecordedOutcome $decide
     */
    public function record(
        PasswordBindAttempt $attempt,
        callable $decide,
    ): RecordedOutcome {
        $recorded = $decide($attempt->state);
        $this->recordedChanges = $recorded->changes;

        return $recorded->withAccountChange($this->storedChange);
    }
}
