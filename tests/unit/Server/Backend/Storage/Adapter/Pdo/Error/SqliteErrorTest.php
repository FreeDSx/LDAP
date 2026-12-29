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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\DriverErrorInfo;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\SqliteError;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\QueryException;
use PDOException;
use PHPUnit\Framework\TestCase;

final class SqliteErrorTest extends TestCase
{
    public function test_a_busy_database_is_retryable(): void
    {
        self::assertTrue($this->errorWithDriverCode(5)->isRetryableConflict());
    }

    public function test_a_locked_table_is_retryable(): void
    {
        self::assertTrue($this->errorWithDriverCode(6)->isRetryableConflict());
    }

    public function test_memory_exhaustion_is_not_a_retryable_conflict_or_a_statement_limit(): void
    {
        $error = $this->errorWithDriverCode(7);

        self::assertTrue($error->isResourceExhausted());
        self::assertFalse($error->isRetryableConflict());
        self::assertFalse($error->isStatementTooLarge());
        self::assertFalse($error->isConnectionLost());
        self::assertFalse($this->errorWithDriverCode(5)->isResourceExhausted());
    }

    public function test_a_constraint_violation_is_not_retryable(): void
    {
        self::assertFalse($this->errorWithDriverCode(19)->isRetryableConflict());
    }

    public function test_an_exception_without_driver_error_info_is_not_retryable(): void
    {
        $error = new SqliteError(DriverErrorInfo::of(new PDOException('Unable to open database file')));

        self::assertFalse($error->isRetryableConflict());
    }

    public function test_no_failure_is_a_value_too_long_since_the_columns_declare_no_length(): void
    {
        self::assertFalse($this->errorWithDriverCode(1406)->isValueTooLong());
        self::assertFalse($this->errorWithDriverCode(19)->isValueTooLong());
    }

    public function test_a_database_file_that_can_no_longer_be_read_or_opened_is_a_lost_connection(): void
    {
        self::assertTrue($this->errorWithDriverCode(10)->isConnectionLost());
        self::assertTrue($this->errorWithDriverCode(14)->isConnectionLost());
    }

    public function test_the_loss_of_a_process_that_runs_the_statements_is_a_lost_connection(): void
    {
        $error = new SqliteError(DriverErrorInfo::of(new QueryException(
            'The process has ended.',
            [QueryException::CONNECTION_FAILED],
        )));

        self::assertTrue($error->isConnectionLost());
    }

    public function test_a_busy_database_is_not_a_lost_connection(): void
    {
        self::assertFalse($this->errorWithDriverCode(5)->isConnectionLost());
        self::assertFalse($this->errorWithDriverCode(19)->isConnectionLost());
    }

    public function test_binding_more_values_than_the_build_allows_is_a_statement_too_large(): void
    {
        $error = $this->errorWithDriverCode(
            1,
            'too many SQL variables',
        );

        self::assertTrue($error->isStatementTooLarge());
    }

    public function test_a_statement_longer_than_the_build_allows_is_a_statement_too_large(): void
    {
        self::assertTrue($this->errorWithDriverCode(18)->isStatementTooLarge());
    }

    public function test_another_generic_error_is_not_a_statement_too_large(): void
    {
        $error = $this->errorWithDriverCode(
            1,
            'no such table: entries',
        );

        self::assertFalse($error->isStatementTooLarge());
    }

    public function test_a_unique_failure_on_the_dn_is_a_duplicate_dn_only(): void
    {
        $error = $this->errorWithDriverCode(
            19,
            'UNIQUE constraint failed: entries.lc_dn',
        );

        self::assertTrue($error->isDuplicateDn());
        self::assertFalse($error->isDuplicateEntryUuid());
    }

    public function test_a_unique_failure_on_the_uuid_is_a_duplicate_entry_uuid_only(): void
    {
        $error = $this->errorWithDriverCode(
            19,
            'UNIQUE constraint failed: entries.entry_uuid',
        );

        self::assertTrue($error->isDuplicateEntryUuid());
        self::assertFalse($error->isDuplicateDn());
    }

    public function test_another_kind_of_constraint_failure_is_not_a_duplicate(): void
    {
        $error = $this->errorWithDriverCode(
            19,
            'NOT NULL constraint failed: entries.entry_uuid',
        );

        self::assertFalse($error->isDuplicateDn());
        self::assertFalse($error->isDuplicateEntryUuid());
    }

    public function test_a_missing_table_diagnostic_must_name_the_expected_table(): void
    {
        $error = $this->errorWithDriverCode(
            1,
            'no such table: ldap_schema_version',
        );

        self::assertTrue($error->isMissingTable('ldap_schema_version'));
        self::assertFalse($error->isMissingTable('entries'));
    }

    public function test_another_generic_error_is_not_a_missing_table(): void
    {
        $error = $this->errorWithDriverCode(
            1,
            'no such column: version',
        );

        self::assertFalse($error->isMissingTable('ldap_schema_version'));
    }

    public function test_any_generic_refusal_of_the_trigram_table_means_the_build_lacks_it(): void
    {
        self::assertTrue($this->errorWithDriverCode(
            1,
            'no such module: fts5',
        )->isFts5TrigramUnsupported());
        self::assertTrue($this->errorWithDriverCode(
            1,
            'near "VIRTUAL": syntax error',
        )->isFts5TrigramUnsupported());
        self::assertFalse($this->errorWithDriverCode(
            7,
            'out of memory',
        )->isFts5TrigramUnsupported());
    }

    private function errorWithDriverCode(
        int $driverCode,
        string $driverMessage = 'Database failure.',
    ): SqliteError {
        return new SqliteError(new DriverErrorInfo(
            $driverCode,
            $driverMessage,
        ));
    }
}
