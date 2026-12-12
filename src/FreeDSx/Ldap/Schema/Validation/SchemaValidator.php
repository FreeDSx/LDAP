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

namespace FreeDSx\Ldap\Schema\Validation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Exception\SchemaValidationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Schema\Validation\Check\SchemaCheckInterface;
use FreeDSx\Ldap\Schema\Validation\Syntax\AttributeSyntaxResolver;

use function array_push;
use function sprintf;

/**
 * Holds the entry a write leaves behind to the schema.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SchemaValidator
{
    /**
     * @param list<SchemaCheckInterface> $checks Run in this order, so the first violation decides a write's result code.
     * @param list<SchemaCheckInterface> $limitChecks Run after the others, and in every mode since they guard storage.
     */
    public function __construct(
        private Schema $schema,
        private SchemaValidationMode $mode,
        private AttributeSyntaxResolver $syntaxResolver,
        private array $checks,
        private array $limitChecks = [],
    ) {}

    public function mode(): SchemaValidationMode
    {
        return $this->mode;
    }

    /**
     * Runs every check, so a violation a caller may waive cannot hide one it may not.
     *
     * @throws SchemaValidationException
     */
    public function validate(SchemaWrite $write): void
    {
        if ($this->mode === SchemaValidationMode::Off) {
            // An unvalidated write skips resolving object classes, which the limits never read.
            $this->runChecks(
                $this->limitChecks,
                $write,
                new ObjectClassChain(
                    $this->schema,
                    [],
                ),
            );

            return;
        }

        $this->runChecks(
            [
                ...$this->checks,
                ...$this->limitChecks,
            ],
            $write,
            ObjectClassChain::forEntry(
                $this->schema,
                $write->entry,
            ),
        );
    }

    /**
     * Holds an attribute's values to its type's syntax.
     *
     * @throws SchemaValidationException when a value does not conform
     */
    public function validateValues(Attribute $attribute): void
    {
        if ($this->mode === SchemaValidationMode::Off || $this->syntaxResolver->allConform($attribute)) {
            return;
        }

        throw new SchemaValidationException([
            new RuleViolation(
                SchemaRule::AttributeSyntax,
                ResultCode::INVALID_ATTRIBUTE_SYNTAX,
                sprintf(
                    'A value for attribute "%s" does not conform to its syntax.',
                    $attribute->getName(),
                ),
            ),
        ]);
    }

    /**
     * @param list<SchemaCheckInterface> $checks
     *
     * @throws SchemaValidationException
     */
    private function runChecks(
        array $checks,
        SchemaWrite $write,
        ObjectClassChain $classes,
    ): void {
        $violations = [];

        foreach ($checks as $check) {
            array_push(
                $violations,
                ...$check->check(
                    $write,
                    $classes,
                ),
            );
        }

        if ($violations === []) {
            return;
        }

        throw new SchemaValidationException($violations);
    }
}
